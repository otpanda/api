// Exchange-outcome recovery (contract v3): positive exact-match receipts, in-place claim inside the
// single atomic commit batch, first-claim key binding, cross-kind predicates, sealed grant replay.
import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { NativeSessionService, NATIVE_REDIRECT, extensionProfile } from '../src/native-sessions.js';
import { pkceChallenge } from '../src/browser-exchanges.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { createNativeHttp } from '../src/native-http.js';
import { FirstPasskeyEnrollment } from '../src/first-passkey-enrollment.js';
import { CodeCipher } from '../src/code-cipher.js';
import { base64urlEncode } from '../src/tokens.js';
const NOW = 1_800_000_000_000;
async function newKey() { const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']); return base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))); }
async function fixture({ cipher = true } = {}) {
  const db = database(); let now = NOW; const clock = () => now;
  const keys = new Map([['test', await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])]]);
  const cc = cipher ? new CodeCipher({ keys, activeKeyId: 'test' }) : null;
  const native = new NativeSessionService(db, { clock, cipher: cc }), sessions = new DeviceSessionService(db, { clock });
  db.sqlite.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run('owner', now);
  db.sqlite.prepare('INSERT INTO account_emails VALUES(?,?,?,?)').run('owner', 'a@gmail.com', now, now);
  db.sqlite.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run('owner');
  db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('one','owner','google','https://accounts.google.com','one','a@gmail.com',?)").run(now);
  const proof = { authMethod: 'google', issuer: 'https://accounts.google.com', subject: 'one', ownerId: 'owner', generation: 0, purpose: 'authenticate', verifiedAt: now };
  const web = await sessions.issue({ proof, clientKind: 'web' });
  const exchange = async (v, key, svc = native) => { const m = await svc.mint({ sourceDeviceId: web.deviceId, challenge: await pkceChallenge(v), redirectUri: svc.profile.redirects[0] }); return { m, r: await svc.exchange({ code: m.code, verifier: v, redirectUri: svc.profile.redirects[0], renewalKey: key }) }; };
  return { db, native, sessions, web, proof, setNow: v => now = v, now: () => now, exchange, cc };
}
test('happy path unchanged; exact replay settles the same device, mints nothing, renew works after', async () => {
  const f = await fixture(); try {
    const v = 'v'.repeat(43), key = await newKey(), { m, r } = await f.exchange(v, key);
    assert.ok(r.access); assert.equal(r.enrollGrant, undefined, 'no carried grant');
    const q = s => f.db.sqlite.prepare(s).get();
    const devs = q('SELECT count(*) n FROM device_sessions').n, handles = q('SELECT count(*) n FROM device_access_handles').n;
    assert.equal(q('SELECT grant_state g FROM native_exchange_outcomes').g, 'none');
    const r2 = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.deepEqual(r2, { deviceId: r.deviceId, outcome: 'existing', grantState: 'none' });
    assert.equal(q('SELECT count(*) n FROM device_sessions').n, devs, 'no new device');
    assert.equal(q('SELECT count(*) n FROM device_access_handles').n, handles, 'no new access handle');
    const c = await f.native.challenge({ deviceId: r.deviceId, purpose: 'renew' });
    assert.equal(c.deviceId, r.deviceId, 'device recovered by replay is a live device');
  } finally { f.db.sqlite.close(); }
});
test('a wrong verifier does not burn the code; the original request still succeeds', async () => {
  const f = await fixture(); try {
    const v = 'v'.repeat(43), key = await newKey();
    const m = await f.native.mint({ sourceDeviceId: f.web.deviceId, challenge: await pkceChallenge(v), redirectUri: NATIVE_REDIRECT });
    const bad = await f.native.exchange({ code: m.code, verifier: 'w'.repeat(43), redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.equal(bad, undefined);
    assert.equal(f.db.sqlite.prepare('SELECT claimed_at c FROM native_exchanges').get().c, null, 'code not burned');
    const r = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.ok(r.access);
  } finally { f.db.sqlite.close(); }
});
test('the first claim binds its key: replay with a different key is refused, exact key settles', async () => {
  const f = await fixture(); try {
    const v = 'v'.repeat(43), k1 = await newKey(), k2 = await newKey(), { m, r } = await f.exchange(v, k1);
    const wrong = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: k2 });
    assert.equal(wrong, undefined, 'different key never matches the receipt');
    const right = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: k1 });
    assert.equal(right.deviceId, r.deviceId);
  } finally { f.db.sqlite.close(); }
});
test('cross-kind: an android-claimed code replayed as extension never matches', async () => {
  const f = await fixture(); try {
    const v = 'v'.repeat(43), key = await newKey(), { m, r } = await f.exchange(v, key);
    const ext = new NativeSessionService(f.db, { clock: () => f.now(), profile: extensionProfile(['https://ext.example/']), cipher: f.cc });
    const cross = await ext.exchange({ code: m.code, verifier: v, redirectUri: 'https://ext.example/', renewalKey: key });
    assert.equal(cross, undefined);
    const again = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.equal(again.deviceId, r.deviceId, 'same-kind replay still settles');
  } finally { f.db.sqlite.close(); }
});
test('recovery window: replay survives code cleanup; past the outcome window it is the generic refusal', async () => {
  const f = await fixture(); try {
    const v = 'v'.repeat(43), key = await newKey(), { m, r } = await f.exchange(v, key);
    f.setNow(NOW + 120000); await f.native.cleanup();
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM native_exchanges').get().n, 0, 'code row purged');
    const r2 = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.equal(r2.deviceId, r.deviceId, 'receipt outlives the code row');
    f.setNow(NOW + 31 * 86400000); await f.native.cleanup();
    const r3 = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.equal(r3, undefined, 'outside the window: same refusal as an unknown code');
  } finally { f.db.sqlite.close(); }
});
test('carried grant: atomic hand-off, sealed replay returns the same grant while live, unavailable after', async () => {
  const f = await fixture(); try {
    const grant = await new FirstPasskeyEnrollment(f.db, { clock: () => f.now() }).issue({ ...f.proof, deviceId: f.web.deviceId });
    assert.ok(grant);
    const v = 'v'.repeat(43), key = await newKey(), { m, r } = await f.exchange(v, key);
    assert.match(r.enrollGrant, /^otpda_/, 'fresh hand-off in the same batch');
    const liveRow = f.db.sqlite.prepare('SELECT expires_at x FROM google_enrollment_grants WHERE consumed_at IS NULL').get();
    assert.equal(r.enrollGrantExpiresAt, liveRow.x, 'fresh token carries the ACTUAL grant expiry, not a reconstructed one');
    assert.equal(f.db.sqlite.prepare('SELECT grant_state g FROM native_exchange_outcomes').get().g, 'delivered');
    const r2 = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.deepEqual(r2, { deviceId: r.deviceId, outcome: 'existing', grantState: 'delivered', enrollGrant: r.enrollGrant, enrollGrantExpiresAt: liveRow.x }, 'sealed replay returns the identical grant with its actual expiry');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM google_enrollment_grants').get().n, 2, 'replay never re-mints');
    f.setNow(NOW + 121000); // past the 120 s grant cap, inside the outcome window
    const r3 = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.deepEqual(r3, { deviceId: r.deviceId, outcome: 'existing', grantState: 'unavailable' }, 'expired grant is never called delivered, device outcome stays positive');
  } finally { f.db.sqlite.close(); }
});
test('carried grant without a cipher fails BEFORE the claim: nothing spent, retry with a cipher succeeds', async () => {
    const f = await fixture({ cipher: false }); try {
    await new FirstPasskeyEnrollment(f.db, { clock: () => f.now() }).issue({ ...f.proof, deviceId: f.web.deviceId });
    const v = 'v'.repeat(43), key = await newKey();
    const m = await f.native.mint({ sourceDeviceId: f.web.deviceId, challenge: await pkceChallenge(v), redirectUri: NATIVE_REDIRECT });
    const refused = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.equal(refused, undefined);
    assert.equal(f.db.sqlite.prepare('SELECT claimed_at c FROM native_exchanges').get().c, null, 'claim untouched');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM device_sessions').get().n, 1, 'only the web device');
    const keys = new Map([['test', await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])]]);
    const withCipher = new NativeSessionService(f.db, { clock: () => f.now(), cipher: new CodeCipher({ keys, activeKeyId: 'test' }) });
    const r = await withCipher.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.ok(r.access); assert.match(r.enrollGrant, /^otpda_/);
  } finally { f.db.sqlite.close(); }
});
test('concurrent identical requests: exactly one device, both settle on the same device_id', async () => {
  const f = await fixture(); try {
    const v = 'v'.repeat(43), key = await newKey();
    const m = await f.native.mint({ sourceDeviceId: f.web.deviceId, challenge: await pkceChallenge(v), redirectUri: NATIVE_REDIRECT });
    const [a, b] = await Promise.all([
      f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key }),
      f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key })]);
    const settled = [a, b].filter(Boolean);
    assert.equal(settled.length, 2, 'both requests settle');
    assert.equal(a.deviceId, b.deviceId);
    assert.equal(f.db.sqlite.prepare("SELECT count(*) n FROM device_sessions WHERE client_kind='android'").get().n, 1, 'exactly one device row');
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM native_exchange_outcomes').get().n, 1);
  } finally { f.db.sqlite.close(); }
});
test('commit-guard failure rolls the whole batch back: code unspent, no device, no receipt, retry succeeds', async () => {
  const f = await fixture(); try {
    const v = 'v'.repeat(43), key = await newKey();
    const m = await f.native.mint({ sourceDeviceId: f.web.deviceId, challenge: await pkceChallenge(v), redirectUri: NATIVE_REDIRECT });
    f.db.sqlite.prepare('UPDATE account_security SET generation=9').run(); // method guard can no longer match the claimed row
    const failed = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.equal(failed, undefined);
    assert.equal(f.db.sqlite.prepare('SELECT claimed_at c FROM native_exchanges').get().c, null, 'claim rolled back with the batch');
    assert.equal(f.db.sqlite.prepare("SELECT count(*) n FROM device_sessions WHERE client_kind='android'").get().n, 0);
    assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM native_exchange_outcomes').get().n, 0);
    f.db.sqlite.prepare('UPDATE account_security SET generation=0').run();
    const r = await f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
    assert.ok(r.access, 'the identical request still succeeds once the guard passes');
  } finally { f.db.sqlite.close(); }
});

test('replay never discloses a grant that stopped being live: consumed, revoked device, generation change', async () => {
  const settle = async (f, m, v, key) => f.native.exchange({ code: m.code, verifier: v, redirectUri: NATIVE_REDIRECT, renewalKey: key });
  for (const spoil of ['consume', 'revoke', 'generation', 'provider', 'device-expiry', 'device-generation']) {
    const f = await fixture();
    try {
      await new FirstPasskeyEnrollment(f.db, { clock: () => f.now() }).issue({ ...f.proof, deviceId: f.web.deviceId });
      const v = 'v'.repeat(43), key = await newKey(), { m, r } = await f.exchange(v, key);
      assert.match(r.enrollGrant, /^otpda_/); assert.equal(r.grantState, 'delivered');
      const gid = f.db.sqlite.prepare('SELECT grant_id g FROM native_exchange_outcomes').get().g;
      if (spoil === 'consume') f.db.sqlite.prepare('UPDATE google_enrollment_grants SET consumed_at=? WHERE grant_id=?').run(f.now(), gid);
      if (spoil === 'revoke') f.db.sqlite.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=?').run(f.now(), r.deviceId);
      if (spoil === 'generation') f.db.sqlite.prepare('UPDATE account_security SET generation=generation+1').run();
      if (spoil === 'provider') f.db.sqlite.prepare('UPDATE provider_identities SET revoked_at=?').run(f.now());
      if (spoil === 'device-expiry') f.db.sqlite.prepare('UPDATE device_sessions SET expires_at=? WHERE device_id=?').run(f.now() - 1, r.deviceId);
      if (spoil === 'device-generation') f.db.sqlite.prepare('UPDATE device_sessions SET generation=generation+1 WHERE device_id=?').run(r.deviceId);
      const r2 = await settle(f, m, v, key);
      assert.equal(r2.enrollGrantExpiresAt, undefined, spoil + ': no expiry without a token');
      assert.equal(r2.deviceId, r.deviceId, spoil + ': device outcome stays positive');
      assert.equal(r2.grantState, 'unavailable', spoil + ': no live grant, no secret');
      assert.equal(r2.enrollGrant, undefined, spoil + ': secret never disclosed');
    } finally { f.db.sqlite.close(); }
  }
});

test('a browser sign-in enrolls an offline-code key with one grant, and only when the request carries the key', async () => {
  // The exchange route is the Google sign-in on Android and the only sign-in on F-Droid: without this
  // the device ends the sign-in with no offline grant and can never set itself up by itself.
  const f = await fixture(); try {
    const http = createNativeHttp({ sessions: f.sessions, native: f.native, db: f.db, clock: f.now });
    const post = (p, b) => http.fetch(new Request('https://otpanda-api.abrahammurciano.workers.dev' + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }), { clientAddress: '1.1.1.1' });
    const secretHash = base64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('s'.repeat(32)))));
    const v = 'v'.repeat(43), key = await newKey();
    const mint = async () => f.native.mint({ sourceDeviceId: f.web.deviceId, challenge: await pkceChallenge(v), redirectUri: NATIVE_REDIRECT });
    const grants = () => f.db.sqlite.prepare('SELECT count(*) n FROM seed_sync_signin_grants').get().n;
    let m = await mint();
    let r = await post('/auth/native/exchange', { code: m.code, verifier: v, redirect_uri: NATIVE_REDIRECT, renewal_key: key });
    let d = await r.json();
    assert.equal(r.status, 200); assert.equal(d.seed_enroll_grant, undefined, 'no key asked, no grant'); assert.equal(grants(), 0);
    const claimed = () => f.db.sqlite.prepare('SELECT count(*) n FROM native_exchanges WHERE claimed_at IS NOT NULL').get().n;
    const claimedBefore = claimed();
    m = await mint();
    r = await post('/auth/native/exchange', { code: m.code, verifier: v, redirect_uri: NATIVE_REDIRECT, renewal_key: key, enroll: { secretHash: 'short' } });
    assert.equal(r.status, 400, 'malformed key refused');
    assert.equal(claimed(), claimedBefore, 'code not burned');
    assert.equal(grants(), 0);
    m = await mint();
    r = await post('/auth/native/exchange', { code: m.code, verifier: v, redirect_uri: NATIVE_REDIRECT, renewal_key: key, enroll: { secretHash } });
    d = await r.json();
    assert.equal(r.status, 200); assert.ok(d.seed_enroll_grant, 'grant returned'); assert.ok(d.access);
    const row = f.db.sqlite.prepare('SELECT device_id d,owner_id o,credential_id c,expires_at e,secret_hash h FROM seed_sync_signin_grants').get();
    assert.equal(row.d, d.device_id); assert.equal(row.o, 'owner'); assert.equal(row.c, null, 'never an approver key');
    assert.equal(row.e, f.now() + 120000, 'the same 120 s window the other sign-ins use'); assert.equal(row.h, secretHash);
  } finally { f.db.sqlite.close(); }
});
