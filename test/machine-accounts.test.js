import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { MachineAccess, createMachineHandler } from '../src/machine-access.js';
import { createSharingRoutesHttp } from '../src/sharing-routes-http.js';

// GET /v1/machine/accounts: machine-token discovery of exactly the entries the
// token can already read, metadata only. Synthetic accounts, entries and tokens
// throughout; no real user data.
const NOW = 1800000000000;
let V;
async function setup() {
  const db = database();
  V = {};
  for (const a of ['own', 'own2']) {
    await db.prepare('INSERT INTO accounts VALUES (?,?)').bind(a, NOW).run();
    await db.prepare('INSERT INTO account_security (owner_id,generation) VALUES (?,0)').bind(a).run();
    await db.prepare("INSERT INTO passkey_credentials (credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES (?,?,x'00',0,'[]','singleDevice',0,?)").bind('cred-' + a, a, NOW).run();
    await db.prepare("INSERT INTO device_sessions (device_id,owner_id,credential_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES (?,?,?,0,'web',?,?,?)").bind('dev-' + a, a, 'cred-' + a, NOW - 1000, NOW - 1000, NOW + 1e7).run();
    V[a] = { ownerId: a, deviceId: 'dev-' + a, generation: 0, kind: 'web' };
  }
  const entry = (e, o, label, account) => db.prepare('INSERT INTO entries (entry_id,owner_id,service_id,label,account_name,created_at) VALUES (?,?,?,?,?,?)').bind(e, o, 'svc-' + o, label ?? e, account ?? null, NOW).run();
  await entry('e1', 'own', 'First entry', 'first@example.test');
  await entry('e2', 'own', 'Second entry');
  await entry('o1', 'own2', 'Delegated one', 'delegated@example.test');
  await entry('o2', 'own2', 'Delegated two');
  const access = new MachineAccess(db);
  return { db, access };
}
// A reader that fails loudly: discovery must never touch a code path.
const noCodes = { async read() { throw new Error('discovery must not read codes'); } };
const handler = (access, { clock = () => NOW, limit } = {}) => createMachineHandler({ access, reader: noCodes, clock, ...(limit ? { limit } : {}) });
const get = (h, path, token) => h.fetch(new Request('https://otpanda-api.test' + path, { headers: token ? { authorization: 'Bearer ' + token } : {} }));
const mint = async (access, viewer, profile, ttlMs = null, at = NOW) => access.mintToken(viewer, profile, ttlMs, at);

test('lists own and delegated entries, metadata only, with or without a current code', async () => {
  const { db, access } = await setup();
  await access.grant(V.own2, 'own', { mode: 'allow', entryIds: ['o1'], canDelegate: true }, NOW);
  // One entry carries a code; discovery must list it identically and never expose it.
  await db.prepare("INSERT INTO sources (source_id,owner_id,kind,label,created_at) VALUES ('gm','own','gmail','gm',?)").bind(NOW).run();
  await db.prepare("INSERT INTO incoming_codes (owner_id,event_id,source_id,entry_id,envelope,received_at,expires_at,assignment) VALUES ('own','ev0','gm','e1',?,?,?,'confirmed')").bind(JSON.stringify({ code: 'SECRET-CODE' }), NOW, NOW + 60000).run();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const r = await get(handler(access), '/v1/machine/accounts', t.token);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal(r.headers.get('content-type'), 'application/json');
  const body = await r.json();
  assert.equal(body.nextCursor, null);
  assert.deepEqual(body.accounts.map(x => x.entryId), ['e1', 'e2', 'o1']);
  for (const a of body.accounts) assert.deepEqual(Object.keys(a).sort(), ['account', 'entryId', 'label', 'serviceId'], 'metadata only: no seed, code, owner or source field');
  assert.equal(body.accounts[0].account, 'first@example.test');
  assert.equal(body.accounts[1].account, '', 'missing account name lists as empty string');
  assert.equal(JSON.stringify(body).includes('SECRET-CODE'), false);
  db.sqlite.close();
});

test('profile selector decides: allow list, deny list, all including future entries', async () => {
  const { db, access } = await setup();
  await access.grant(V.own2, 'own', { mode: 'allow', entryIds: ['o1'], canDelegate: true }, NOW);
  const allow = await access.createProfile(V.own, { name: 'a', mode: 'allow', entryIds: ['e1', 'o1'] }, NOW);
  const deny = await access.createProfile(V.own, { name: 'd', mode: 'deny', entryIds: ['e1'] }, NOW);
  const all = await access.createProfile(V.own, { name: 'all', mode: 'all' }, NOW);
  // Created after the profiles: full and deny profiles cover it, the allow list does not.
  await db.prepare("INSERT INTO entries (entry_id,owner_id,service_id,label,created_at) VALUES ('e9','own','svc-own','e9',?)").bind(NOW + 1).run();
  const list = async p => (await (await get(handler(access), '/v1/machine/accounts', (await mint(access, V.own, p)).token)).json()).accounts.map(x => x.entryId);
  assert.deepEqual(await list(allow), ['e1', 'o1']);
  assert.deepEqual(await list(deny), ['e2', 'e9', 'o1']);
  assert.deepEqual(await list(all), ['e1', 'e2', 'e9', 'o1']);
  db.sqlite.close();
});

test('delegation ceiling: no automation, no listing; a later delegation start excludes older tokens', async () => {
  const { db, access } = await setup();
  // Shared for the human recipient only: machines are not delegated yet.
  await access.grant(V.own2, 'own', { mode: 'allow', entryIds: ['o1'], canDelegate: false }, NOW);
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t1 = await mint(access, V.own, p, null, NOW);
  const list = async token => (await (await get(handler(access), '/v1/machine/accounts', token)).json()).accounts.map(x => x.entryId);
  assert.deepEqual(await list(t1.token), ['e1', 'e2'], 'no delegation, no machine listing of the shared entry');
  // Turning delegation on restarts the grant's machine authority: the older token stays blind.
  await access.grant(V.own2, 'own', { mode: 'allow', entryIds: ['o1'], canDelegate: true }, NOW + 10);
  assert.deepEqual(await list(t1.token), ['e1', 'e2'], 'token minted before delegation does not gain it');
  const t2 = await mint(access, V.own, p, null, NOW + 10);
  assert.deepEqual(await list(t2.token), ['e1', 'e2', 'o1'], 'fresh token sees the delegated entry');
  db.sqlite.close();
});

test('expired, revoked, profile-revoked, missing and malformed tokens all get the same 401', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const dead = await mint(access, V.own, p, 1000, NOW);
  assert.equal((await get(handler(access, { clock: () => NOW + 2000 }), '/v1/machine/accounts', dead.token)).status, 401, 'expired');
  const revoked = await mint(access, V.own, p);
  await access.revokeToken(V.own, p, revoked.tokenId, NOW);
  assert.equal((await get(handler(access), '/v1/machine/accounts', revoked.token)).status, 401, 'revoked token');
  const p2 = await access.createProfile(V.own, { name: 'ci2', mode: 'all' }, NOW);
  const orphan = await mint(access, V.own, p2);
  await access.revokeProfile(V.own, p2, NOW);
  assert.equal((await get(handler(access), '/v1/machine/accounts', orphan.token)).status, 401, 'revoked profile');
  const live = await mint(access, V.own, p);
  const h = handler(access);
  for (const token of [undefined, 'garbage', live.token.slice(0, -1) + 'x']) assert.equal((await get(h, '/v1/machine/accounts', token)).status, 401);
  db.sqlite.close();
});

test('token revoked between the page query and the final snapshot releases nothing', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const real = access.verifyToken.bind(access);
  let calls = 0;
  access.verifyToken = async (...args) => {
    calls++;
    if (calls === 2) await db.prepare('UPDATE machine_tokens SET revoked_at=?1 WHERE token_id=?2').bind(NOW, t.tokenId).run();
    return real(...args);
  };
  assert.equal((await get(handler(access), '/v1/machine/accounts', t.token)).status, 401);
  assert.equal(calls, 2);
  db.sqlite.close();
});

test('grant revoked mid-flight: the narrowed entry is dropped from the page, not released', async () => {
  const { db, access } = await setup();
  await access.grant(V.own2, 'own', { mode: 'allow', entryIds: ['o1'], canDelegate: true }, NOW);
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const real = db.prepare.bind(db);
  let narrowed = false;
  db.prepare = sql => {
    if (!narrowed && /u\.entry_id IN \(/.test(sql)) {
      narrowed = true;
      db.sqlite.prepare("UPDATE access_grants SET revoked_at=? WHERE owner_id='own2' AND grantee_id='own'").run(NOW);
    }
    return real(sql);
  };
  const r = await get(handler(access), '/v1/machine/accounts', t.token);
  assert.equal(r.status, 200);
  assert.equal(narrowed, true, 'final per-row eligibility snapshot ran');
  assert.deepEqual((await r.json()).accounts.map(x => x.entryId), ['e1', 'e2'], 'delegated entry vanished mid-flight is omitted');
  db.sqlite.close();
});

test('strict transport: one opaque cursor, no other params, GET only, uniform 404 for wrong method', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const h = handler(access);
  assert.equal((await get(h, '/v1/machine/accounts?after=', t.token)).status, 400, 'empty cursor');
  assert.equal((await get(h, '/v1/machine/accounts?after=e1&after=e2', t.token)).status, 400, 'duplicate cursor');
  assert.equal((await get(h, '/v1/machine/accounts?after=e1&x=1', t.token)).status, 400, 'unknown param');
  assert.equal((await get(h, '/v1/machine/accounts?limit=5', t.token)).status, 400, 'client-chosen page size');
  assert.equal((await get(h, '/v1/machine/accounts?after=' + 'a'.repeat(257), t.token)).status, 400, 'overlong cursor');
  assert.equal((await get(h, '/v1/machine/nope', t.token)).status, 404);
  assert.equal((await h.fetch(new Request('https://otpanda-api.test/v1/machine/accounts', { method: 'POST', headers: { authorization: 'Bearer ' + t.token } }))).status, 404, 'POST is not_found, same as the code route');
  db.sqlite.close();
});

test('paging by opaque entryId: 100 per page, cursor resume, no duplicates, no silent truncation', async () => {
  const { db, access } = await setup();
  for (let i = 0; i < 105; i++) await db.prepare("INSERT INTO entries (entry_id,owner_id,service_id,label,created_at) VALUES (?,'own','svc-own',?,?)").bind('pg' + String(i).padStart(4, '0'), 'page ' + i, NOW).run();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const h = handler(access);
  const first = await (await get(h, '/v1/machine/accounts', t.token)).json();
  assert.equal(first.accounts.length, 100);
  assert.ok(first.nextCursor, 'a full page always carries its cursor');
  const ids = first.accounts.map(x => x.entryId);
  assert.deepEqual(ids, [...ids].sort(), 'stable entryId order');
  assert.equal(first.nextCursor, ids[ids.length - 1]);
  const second = await (await get(h, '/v1/machine/accounts?after=' + first.nextCursor, t.token)).json();
  assert.equal(second.nextCursor, null);
  assert.equal(second.accounts.length, 7, 'e1, e2 and the remaining page entries');
  const all = [...ids, ...second.accounts.map(x => x.entryId)];
  assert.equal(new Set(all).size, all.length, 'no duplicates across pages');
  assert.equal(all.length, 107);
  // A cursor past the end is a valid empty page, not an error.
  assert.deepEqual(await (await get(h, '/v1/machine/accounts?after=zzz', t.token)).json(), { accounts: [], nextCursor: null });
  db.sqlite.close();
});

test('discovery shares the per-profile 60/min bucket with code reads', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const h = createMachineHandler({ access, reader: { async read() { return undefined; } }, clock: () => NOW, limit: 2 });
  assert.equal((await get(h, '/v1/machine/accounts', t.token)).status, 200);
  assert.equal((await get(h, '/v1/machine/code?entry=e1&source=sms', t.token)).status, 404, 'unknown to the stub reader, but the bucket is consumed');
  const blocked = await get(h, '/v1/machine/accounts', t.token);
  assert.equal(blocked.status, 429, 'third call in the window exceeds the shared bucket');
  assert.ok(blocked.headers.get('retry-after'));
  assert.equal(blocked.headers.get('cache-control'), 'no-store');
  db.sqlite.close();
});

test('page boundary exactness: exactly 100 entries ends without a cursor, 101 carries one', async () => {
  const { db, access } = await setup();
  let made = 0;
  const fill = async n => { for (let i = 0; i < n; i++, made++) await db.prepare("INSERT INTO entries (entry_id,owner_id,service_id,label,created_at) VALUES (?,'own2','svc-own2',?,?)").bind('bx' + String(made).padStart(4, '0'), 'box ' + made, NOW).run(); };
  await access.grant(V.own2, 'own', { mode: 'all', canDelegate: true }, NOW);
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'deny', entryIds: ['e1', 'e2'] }, NOW); // exactly the delegated own2 entries remain
  const t = await mint(access, V.own, p);
  const h = handler(access);
  await fill(98); // plus delegated o1 and o2: exactly 100 reachable
  const exact = await (await get(h, '/v1/machine/accounts', t.token)).json();
  assert.equal(exact.accounts.length, 100);
  assert.equal(exact.nextCursor, null, 'a full page that happens to be the end has no cursor');
  await fill(1); // 101 reachable
  const over = await (await get(h, '/v1/machine/accounts', t.token)).json();
  assert.equal(over.accounts.length, 100);
  assert.ok(over.nextCursor, 'one more entry means a cursor');
  db.sqlite.close();
});

test('a row dropped by the final re-resolve leaves a short page that still carries its cursor', async () => {
  const { db, access } = await setup();
  for (let i = 0; i < 100; i++) await db.prepare("INSERT INTO entries (entry_id,owner_id,service_id,label,created_at) VALUES (?,'own','svc-own',?,?)").bind('pg' + String(i).padStart(4, '0'), 'page ' + i, NOW).run();
  await access.grant(V.own2, 'own', { mode: 'allow', entryIds: ['o1'], canDelegate: true }, NOW); // 'o1' sorts into the first raw page
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'deny', entryIds: ['e1', 'e2'] }, NOW);
  const t = await mint(access, V.own, p);
  const real = db.prepare.bind(db);
  let narrowed = false;
  db.prepare = sql => {
    if (!narrowed && /u\.entry_id IN \(/.test(sql)) {
      narrowed = true;
      db.sqlite.prepare("UPDATE access_grants SET revoked_at=? WHERE owner_id='own2' AND grantee_id='own'").run(NOW);
    }
    return real(sql);
  };
  const h = handler(access);
  const first = await (await get(h, '/v1/machine/accounts', t.token)).json();
  assert.equal(first.accounts.length, 99, 'the narrowed delegated row is dropped');
  assert.ok(!first.accounts.some(x => x.entryId === 'o1'));
  assert.equal(first.nextCursor, 'pg0098', 'short page is not mistaken for the end: cursor still set');
  const second = await (await get(h, '/v1/machine/accounts?after=' + first.nextCursor, t.token)).json();
  assert.deepEqual(second.accounts.map(x => x.entryId), ['pg0099']);
  assert.equal(second.nextCursor, null);
  db.sqlite.close();
});

test('a denied rate limit runs no listing query at all', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  let listed = 0;
  const real = access.listReadableEntries.bind(access);
  access.listReadableEntries = async (...args) => { listed++; return real(...args); };
  const h = handler(access, { limit: 1 });
  assert.equal((await get(h, '/v1/machine/accounts', t.token)).status, 200);
  assert.equal(listed, 1);
  assert.equal((await get(h, '/v1/machine/accounts', t.token)).status, 429);
  assert.equal(listed, 1, '429 before any eligibility read');
  db.sqlite.close();
});

test('token expiring at the final snapshot releases nothing', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p, 1000, NOW); // expires NOW+1000
  let ticks = 0;
  const clock = () => { ticks++; return ticks >= 3 ? NOW + 2000 : NOW; }; // auth, rate, final snapshot
  assert.equal((await get(createMachineHandler({ access, reader: noCodes, clock }), '/v1/machine/accounts', t.token)).status, 401);
  assert.equal(ticks, 3, 'expiry was only true at the final check');
  db.sqlite.close();
});

test('any bounded string is a safe cursor: no 500, excluded or deleted ids resume cleanly', async () => {
  const { db, access } = await setup();
  await db.prepare("INSERT INTO entries (entry_id,owner_id,service_id,label,created_at) VALUES ('k2','own','svc-own','k2',?)").bind(NOW).run();
  await db.prepare("INSERT INTO entries (entry_id,owner_id,service_id,label,created_at) VALUES ('k3','own','svc-own','k3',?)").bind(NOW).run();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'deny', entryIds: ['k2'] }, NOW); // k2 readable as a position, never listed
  const t = await mint(access, V.own, p);
  const h = handler(access);
  for (const cursor of ['a'.repeat(200), 'odd/cursor%chars', 'k2']) {
    const r = await get(h, '/v1/machine/accounts?after=' + encodeURIComponent(cursor), t.token);
    assert.equal(r.status, 200, 'no 500 for cursor ' + JSON.stringify(cursor.slice(0, 20)));
  }
  const afterK2 = await (await get(h, '/v1/machine/accounts?after=k2', t.token)).json();
  assert.deepEqual(afterK2.accounts.map(x => x.entryId), ['k3'], 'an excluded cursor id still resumes by position');
  assert.deepEqual((await (await get(h, '/v1/machine/accounts', t.token)).json()).accounts.map(x => x.entryId), ['e1', 'e2', 'k3'], 'selector excludes k2 everywhere');
  db.sqlite.close();
});

test('discovery 200 carries exactly the code-read 200 header shape: no-store, json, no CORS', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const reader = { async read(profileId, issuedAt, entryId) { return { entryId, codes: { sms: { code: '000000', receivedAt: NOW, expiresAt: NOW + 60000 } } }; } };
  const h = createMachineHandler({ access, reader, clock: () => NOW });
  const code = await get(h, '/v1/machine/code?entry=e1&source=sms', t.token);
  const list = await get(h, '/v1/machine/accounts', t.token);
  assert.equal(code.status, 200);
  assert.equal(list.status, 200);
  const names = r => [...r.headers.keys()].sort();
  assert.deepEqual(names(list), names(code), 'identical response header set to the established machine route');
  assert.equal(list.headers.get('access-control-allow-origin'), null);
  db.sqlite.close();
});

test('composed sharing routes mount discovery next to the code read; unknown machine paths stay absent', async () => {
  const { db, access } = await setup();
  const p = await access.createProfile(V.own, { name: 'ci', mode: 'all' }, NOW);
  const t = await mint(access, V.own, p);
  const sessions = { async authenticate() { return undefined; } };
  const routes = createSharingRoutesHttp({ db, access, reader: noCodes, sessions, clock: () => NOW });
  const r = await get(routes, '/v1/machine/accounts', t.token);
  assert.equal(r.status, 200);
  assert.deepEqual((await r.json()).accounts.map(x => x.entryId), ['e1', 'e2']);
  assert.equal((await get(routes, '/v1/machine/unknown', t.token)).status, 404);
  assert.equal((await get(routes, '/v1/machine', t.token)).status, 404);
  db.sqlite.close();
});
