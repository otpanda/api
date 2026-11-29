// Contract: typed-email share (user decision 2026-11-28). An address holding an account gets an
// immediate grant (recipient can always remove it); any other address gets a single-use invite
// mailed to that mailbox, bound so only that mailbox can accept after signup or sign-in. The
// success response is identical either way: no account-existence signal.
import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { PasskeySignupService } from '../src/passkey-signup.js';
import { AccountIdentityService } from '../src/account-identity.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { MachineAccess } from '../src/machine-access.js';
import { createSharingManageHttp } from '../src/sharing-manage-http.js';
import { authenticator } from './passkey-fixture.js';
import { CodeCipher } from '../src/code-cipher.js';
import { SourceEntryStore } from '../src/source-entries.js';
const NOW = 1_800_000_000_000, API = 'https://otpanda-api.abrahammurciano.workers.dev', APP = 'https://otpanda.github.io';
async function setup() {
  const db = database(), clock = () => NOW, sessions = new DeviceSessionService(db, { clock });
  const identity = new AccountIdentityService(db, { clock }), signup = new PasskeySignupService(db, { clock });
  async function account(email, binding) {
    const { token } = await identity.issueEmailChallenge({ purpose: 'signup-email', email });
    const c = await signup.begin({ email, emailToken: token, binding });
    const acc = await signup.finish({ token: c.token, binding, response: authenticator().registration({ expected: c.options.challenge }) });
    const issued = await sessions.issue({ proof: { ...acc, purpose: 'authenticate', verifiedAt: NOW }, clientKind: 'web' });
    return { acc, issued };
  }
  const owner = await account('owner@example.test', 'owner'), recipient = await account('recipient@example.test', 'recipient');
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const sources = new SourceEntryStore(db, new CodeCipher({ keys: new Map([['test', key]]), activeKeyId: 'test' }));
  const entry = await sources.createEntry(owner.acc.ownerId, 'test', 'Shared entry', NOW);
  const sent = [], access = new MachineAccess(db), http = createSharingManageHttp({ db, access, sessions, clock, deliver: async p => { sent.push(p); return true; } });
  const call = (path, { bearer, body } = {}) => http.fetch(new Request(API + path, { method: 'POST', headers: { origin: APP, 'content-type': 'application/json', ...(bearer ? { authorization: 'Bearer ' + bearer } : {}) }, body: JSON.stringify(body ?? {}) }));
  const share = (bearer, body) => call('/v1/manage/sharing/share-by-email', { bearer, body });
  return { db, owner, recipient, access, call, share, entry, sent, account };
}
test('an address holding an account gets an immediate grant and is remembered; no invite, no mail, uniform response', async () => {
  const f = await setup();
  try {
    const b = f.owner.issued.access;
    const r = await f.share(b, { email: 'recipient@example.test', mode: 'allow', entryIds: [f.entry], canDelegate: false });
    assert.equal(r.status, 200); assert.deepEqual(await r.json(), { ok: true });
    assert.equal(f.sent.length, 0, 'existing account: no mail');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_invites').get().n, 0, 'existing account: no invite');
    const g = f.db.sqlite.prepare('SELECT mode m, can_delegate d FROM access_grants WHERE grantee_id=?').get(f.recipient.acc.ownerId);
    assert.equal(g.m, 'allow'); assert.equal(g.d, 0);
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_grant_entries').get().n, 1, 'entry list copied');
    const contacts = await (await f.call('/v1/manage/sharing/contacts/list', { bearer: b, body: {} })).json();
    assert.equal(contacts.contacts.length, 1); assert.equal(contacts.contacts[0].grant?.mode, 'allow', 'remembered with its grant');
  } finally { f.db.sqlite.close(); }
});
test('a repeat share updates the existing grant and keeps one remembered contact', async () => {
  const f = await setup();
  try {
    const b = f.owner.issued.access;
    await f.share(b, { email: 'recipient@example.test', mode: 'allow', entryIds: [f.entry], canDelegate: false });
    const r = await f.share(b, { email: 'recipient@example.test', mode: 'all', entryIds: [], canDelegate: true });
    assert.equal(r.status, 200);
    const g = f.db.sqlite.prepare('SELECT mode m, can_delegate d, revoked_at v FROM access_grants WHERE grantee_id=?').get(f.recipient.acc.ownerId);
    assert.equal(g.m, 'all'); assert.equal(g.d, 1); assert.equal(g.v, null);
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM sharing_contacts WHERE contact_id=?').get(f.recipient.acc.ownerId).n, 1);
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_grant_entries').get().n, 0, 'all takes no entry list');
  } finally { f.db.sqlite.close(); }
});
test('an unknown address gets a mailbox-bound single-use invite mail; only that mailbox can accept', async () => {
  const f = await setup();
  try {
    const b = f.owner.issued.access;
    const r = await f.share(b, { email: 'stranger@example.test', mode: 'all', entryIds: [], canDelegate: true });
    assert.equal(r.status, 200); assert.deepEqual(await r.json(), { ok: true });
    assert.equal(f.sent.length, 1); assert.equal(f.sent[0].to, 'stranger@example.test');
    const inv = f.db.sqlite.prepare('SELECT recipient_email e, expires_at x, accepted_at a FROM access_invites').get();
    assert.equal(inv.e, 'stranger@example.test'); assert.equal(inv.x, NOW + 3 * 86400000, 'three-day invite');
    // A different signed-in account cannot take the mailed link.
    assert.equal((await f.call('/v1/manage/sharing/invite/accept', { bearer: f.recipient.issued.access, body: { token: f.sent[0].token } })).status, 404, 'bound to the addressed mailbox');
    // The addressed mailbox signs up, then accepts (the app does this automatically on open).
    const stranger = await f.account('stranger@example.test', 'stranger');
    const acc = await f.call('/v1/manage/sharing/invite/accept', { bearer: stranger.issued.access, body: { token: f.sent[0].token } });
    assert.equal(acc.status, 200); assert.deepEqual(await acc.json(), { ok: true, mode: 'all', canDelegate: true });
    assert.equal(f.db.sqlite.prepare("SELECT count(*) n FROM access_grants WHERE mode='all' AND grantee_id=?").get(stranger.acc.ownerId).n, 1);
  } finally { f.db.sqlite.close(); }
});
test('the owner address takes the mail branch (no self-grant) with the same uniform response', async () => {
  const f = await setup();
  try {
    const b = f.owner.issued.access;
    const r = await f.share(b, { email: 'owner@example.test', mode: 'all', entryIds: [], canDelegate: false });
    assert.equal(r.status, 200); assert.deepEqual(await r.json(), { ok: true });
    assert.equal(f.sent.length, 1, 'own address is treated as a mailed invite');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_grants').get().n, 0, 'no self-grant');
  } finally { f.db.sqlite.close(); }
});
test('deny stays retired on this route; invalid addresses are refused; the mailbox cap is uniform', async () => {
  const f = await setup();
  try {
    const b = f.owner.issued.access;
    assert.equal((await f.share(b, { email: 'recipient@example.test', mode: 'deny', entryIds: [], canDelegate: false })).status, 400, 'deny retired');
    assert.equal((await f.share(b, { email: 'not-an-email', mode: 'all', entryIds: [], canDelegate: false })).status, 400, 'invalid address');
    for (let i = 0; i < 3; i++) assert.equal((await f.share(b, { email: 'cap@example.test', mode: 'all', entryIds: [], canDelegate: false })).status, 200);
    assert.equal((await f.share(b, { email: 'cap@example.test', mode: 'all', entryIds: [], canDelegate: false })).status, 429, 'recipient mailbox cap');
    assert.equal(f.sent.length, 3, 'capped before delivery');
  } finally { f.db.sqlite.close(); }
});
// Race closure: the mailbox verified by a read must still hold inside the consuming/granting write itself.
function afterFirst(db, needle, mutate) {
  return new Proxy(db, { get(t, k) {
    if (k !== 'prepare') { const v = t[k]; return typeof v === 'function' ? v.bind(t) : v; }
    return sql => { const st = t.prepare(sql); if (!sql.includes(needle)) return st;
      return new Proxy(st, { get(s, kk) { const v = s[kk]; if (kk === 'bind') return (...a) => { const b = v.apply(s, a); return new Proxy(b, { get(bs, bk) { const bv = bs[bk]; if (bk === 'first') return async () => { const r = await bv.call(bs); mutate(); return r; }; return typeof bv === 'function' ? bv.bind(bs) : bv; } }); }; return typeof v === 'function' ? v.bind(s) : v; } }); }; } });
}
test('race: recipient mailbox changes after the accept pre-check but before the consuming write: no grant, invite stays open', async () => {
  const f = await setup();
  try {
    const b = f.owner.issued.access;
    await f.share(b, { email: 'newcomer@example.test', mode: 'allow', entryIds: [f.entry], canDelegate: false });
    const token = f.sent[0].token, rid = f.recipient.acc.ownerId;
    f.db.sqlite.prepare('UPDATE account_mailbox_keys SET mailbox_key=? WHERE owner_id=?').run('newcomer@example.test', rid);
    const raced = new MachineAccess(afterFirst(f.db, 'FROM account_mailbox_keys WHERE owner_id=?1 AND mailbox_key=?2', () => f.db.sqlite.prepare('UPDATE account_mailbox_keys SET mailbox_key=? WHERE owner_id=?').run('moved@example.test', rid)));
    const http = createSharingManageHttp({ db: f.db, access: raced, sessions: new DeviceSessionService(f.db, { clock: () => NOW }), clock: () => NOW });
    const r = await http.fetch(new Request(API + '/v1/manage/sharing/invite/accept', { method: 'POST', headers: { origin: APP, 'content-type': 'application/json', authorization: 'Bearer ' + f.recipient.issued.access }, body: JSON.stringify({ token }) }));
    assert.equal(r.status, 404, 'must not accept');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_grants WHERE grantee_id=?').get(rid).n, 0, 'no grant');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_invites WHERE accepted_at IS NOT NULL').get().n, 0, 'invite not consumed');
  } finally { f.db.sqlite.close(); }
});
test('race: existing account changes mailbox between lookup and grant write: no grant to the wrong account, falls to a bound invite', async () => {
  const f = await setup();
  try {
    const rid = f.recipient.acc.ownerId, b = f.owner.issued.access;
    const raced = new MachineAccess(afterFirst(f.db, 'SELECT owner_id FROM account_mailbox_keys WHERE mailbox_key=?1', () => f.db.sqlite.prepare('UPDATE account_mailbox_keys SET mailbox_key=? WHERE owner_id=?').run('moved@example.test', rid)));
    const http = createSharingManageHttp({ db: f.db, access: raced, sessions: new DeviceSessionService(f.db, { clock: () => NOW }), clock: () => NOW, deliver: async p => { f.sent.push(p); return true; } });
    const r = await http.fetch(new Request(API + '/v1/manage/sharing/share-by-email', { method: 'POST', headers: { origin: APP, 'content-type': 'application/json', authorization: 'Bearer ' + b }, body: JSON.stringify({ email: 'recipient@example.test', mode: 'allow', entryIds: [f.entry], canDelegate: false }) }));
    assert.equal(r.status, 200); assert.deepEqual(await r.json(), { ok: true });
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_grants WHERE grantee_id=?').get(rid).n, 0, 'no grant to the account that no longer holds the mailbox');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM access_invites WHERE recipient_email=?').get('recipient@example.test').n, 1, 'bound invite instead');
  } finally { f.db.sqlite.close(); }
});
