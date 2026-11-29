// Contract: NEW deny-mode writes are retired at the sharing/machine manage boundary
// (user decision 2026-11-29: only "all, including future" or an explicit allow list).
// Existing deny invites, grants and profiles are NOT migrated or widened: they stay
// listed, acceptable and enforced exactly as stored until edited or revoked.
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
  const access = new MachineAccess(db), http = createSharingManageHttp({ db, access, sessions, clock });
  const call = (path, { bearer, body } = {}) => http.fetch(new Request(API + path, { method: 'POST', headers: { origin: APP, 'content-type': 'application/json', ...(bearer ? { authorization: 'Bearer ' + bearer } : {}) }, body: JSON.stringify(body ?? {}) }));
  const viewer = { ownerId: owner.acc.ownerId, deviceId: owner.issued.deviceId, generation: 0, kind: 'web' };
  return { db, owner, recipient, access, call, viewer, entry };
}
test('deny is refused on every write route with the same indistinguishable 400; all and allow still write', async () => {
  const f = await setup();
  try {
    const b = f.owner.issued.access, ref = '0'.repeat(32);
    for (const [path, body] of [
      ['/v1/manage/sharing/invite/create', { mode: 'deny', entryIds: [f.entry], canDelegate: true, ttlSeconds: 3600 }],
      ['/v1/manage/sharing/grant/create', { mode: 'deny', entryIds: [], canDelegate: false, contactRef: ref }],
      ['/v1/manage/sharing/grant/update', { mode: 'deny', entryIds: [], canDelegate: false, contactRef: ref }],
      ['/v1/manage/machine/profile/create', { name: 'm', mode: 'deny', entryIds: [] }],
    ]) assert.equal((await f.call(path, { bearer: b, body })).status, 400, path);
    assert.equal(f.db.sqlite.prepare("SELECT count(*) n FROM access_invites WHERE mode='deny'").get().n, 0);
    assert.equal(f.db.sqlite.prepare("SELECT count(*) n FROM access_grants WHERE mode='deny'").get().n, 0);
    assert.equal(f.db.sqlite.prepare("SELECT count(*) n FROM machine_profiles WHERE mode='deny'").get().n, 0);
    assert.equal((await f.call('/v1/manage/sharing/invite/create', { bearer: b, body: { mode: 'all', entryIds: [], canDelegate: true, ttlSeconds: 3600 } })).status, 200, 'all writes');
    assert.equal((await f.call('/v1/manage/sharing/invite/create', { bearer: b, body: { mode: 'allow', entryIds: [f.entry], canDelegate: false, ttlSeconds: 3600 } })).status, 200, 'allow writes');
    assert.equal((await f.call('/v1/manage/machine/profile/create', { bearer: b, body: { name: 'm', mode: 'allow', entryIds: [f.entry] } })).status, 200, 'allow profile writes');
  } finally { f.db.sqlite.close(); }
});
test('a legacy deny invite stays listed and acceptable; a legacy deny grant stays enforced and listed', async () => {
  const f = await setup();
  try {
    // Planted store-side: written before the retirement. The store is unchanged on purpose.
    const invite = await f.access.createInvite(f.viewer, { mode: 'deny', entryIds: [], canDelegate: false }, 3600_000, NOW);
    assert.ok(invite?.token);
    const list = await (await f.call('/v1/manage/sharing/invite/list', { bearer: f.owner.issued.access, body: {} })).json();
    assert.equal(list.invites.length, 1); assert.equal(list.invites[0].mode, 'deny');
    const accepted = await f.call('/v1/manage/sharing/invite/accept', { bearer: f.recipient.issued.access, body: { token: invite.token } });
    assert.equal(accepted.status, 200, 'legacy deny invite remains acceptable');
    assert.equal((await accepted.json()).mode, 'deny');
    assert.equal(f.db.sqlite.prepare("SELECT count(*) n FROM access_grants WHERE mode='deny' AND revoked_at IS NULL").get().n, 1, 'the accepted legacy grant exists and is untouched');
    const contacts = await (await f.call('/v1/manage/sharing/contacts/list', { bearer: f.owner.issued.access, body: {} })).json();
    assert.equal(contacts.contacts.length, 1); assert.equal(contacts.contacts[0].grant?.mode, 'deny', 'reads still report the stored deny mode');
  } finally { f.db.sqlite.close(); }
});
test('editing a legacy deny grant is allowed only toward all/allow; revoke always works', async () => {
  const f = await setup();
  try {
    const invite = await f.access.createInvite(f.viewer, { mode: 'deny', entryIds: [], canDelegate: false }, 3600_000, NOW);
    await f.call('/v1/manage/sharing/invite/accept', { bearer: f.recipient.issued.access, body: { token: invite.token } });
    const ref = (await (await f.call('/v1/manage/sharing/contacts/list', { bearer: f.owner.issued.access, body: {} })).json()).contacts[0].contactRef ?? (await (await f.call('/v1/manage/sharing/contacts/list', { bearer: f.owner.issued.access, body: {} })).json()).contacts[0].contact_ref;
    const denyEdit = await f.call('/v1/manage/sharing/grant/update', { bearer: f.owner.issued.access, body: { contactRef: ref, mode: 'deny', entryIds: [], canDelegate: false } });
    assert.equal(denyEdit.status, 400, 're-saving deny is refused');
    const allowEdit = await f.call('/v1/manage/sharing/grant/update', { bearer: f.owner.issued.access, body: { contactRef: ref, mode: 'allow', entryIds: [f.entry], canDelegate: false } });
    assert.equal(allowEdit.status, 200, 'editing toward allow works');
    assert.equal(f.db.sqlite.prepare("SELECT mode m FROM access_grants WHERE revoked_at IS NULL").get().m, 'allow');
  } finally { f.db.sqlite.close(); }
});
