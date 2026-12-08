// Populated migration preservation: 0071 rebuilds device_sessions/native_exchanges (CHECK widening).
// Every transitively affected table, including cascade children like assignment_receipts, must come
// through with row content identical. FK checks alone cannot catch a cascade delete (primary audit).
import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
const NOW = 1_800_000_000_000, H = 'a'.repeat(64), CH = 'c'.repeat(43), PK = 'p'.repeat(87);
const AFFECTED = ['access_lineages','assignment_intents','assignment_receipts','browser_exchanges','device_access_handles','device_refresh_handles','device_session_info','device_sessions','enrolled_approvals','google_enrollment_grants','native_challenges','native_exchanges','native_keys','passkey_add_authorizations','realtime_tickets','rule_intents'];
function seed(sqlite) {
  const run = (s, ...p) => sqlite.prepare(s).run(...p);
  run('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)', 'owner', NOW);
  run("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('one','owner','google','i','s','e',?)", NOW);
  for (const [dev, kind] of [['web1', 'web'], ['dev1', 'android']])
    run("INSERT INTO device_sessions(device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES(?,'owner',NULL,'one',0,?,?,?,?)", dev, kind, NOW, NOW, NOW + 10 ** 7);
  run("INSERT INTO access_lineages(lineage_id,device_id,public_key,created_at) VALUES('lin1','dev1',?,?)", PK, NOW);
  run("INSERT INTO assignment_intents(intent_id,owner_id,device_id,generation,source_id,event_id,entry_id,entry_revision,envelope,received_at,code_expires_at,action_digest,created_at,expires_at,consumed_at,result_expires_at) VALUES('ai1','owner','dev1',0,'s','e','entry',1,'{}',?,?,?,?,?,?,?)", NOW, NOW + 1, H, NOW, NOW + 1, NOW, NOW + 1);
  run("INSERT INTO assignment_receipts(intent_id,assignment_changes) VALUES('ai1',1)");
  run("INSERT INTO browser_exchanges(exchange_id,secret_digest,device_id,challenge,redirect_uri,created_at,expires_at) VALUES('be1',?,'dev1',?,'r',?,?)", H, CH, NOW, NOW + 1);
  run("INSERT INTO device_access_handles(handle_id,secret_digest,device_id,created_at,expires_at,lineage_id) VALUES('h1',?,'dev1',?,?,'lin1')", H, NOW, NOW + 1);
  run("INSERT INTO device_refresh_handles(handle_id,secret_digest,device_id,created_at,used_at) VALUES('rh1',?,'dev1',?,NULL)", H, NOW);
  run("INSERT OR REPLACE INTO device_session_info(device_id,owner_id,browser,os,name) VALUES('dev1','owner','chrome','android','d')");
  run("INSERT INTO enrolled_approvals(change_id,owner_id,generation,kind,target,target_jwk,requester_device_id,requester_label,created_at,expires_at) VALUES('ea1','owner',0,'passkey-add',NULL,NULL,'dev1',NULL,?,?)", NOW, NOW + 1);
  run("INSERT INTO google_enrollment_grants(grant_id,secret_digest,owner_id,device_id,generation,issuer,subject,created_at,expires_at,consumed_at) VALUES('g1',?,'owner','dev1',0,'i','s',?,?,NULL)", H, NOW, NOW + 1);
  run("INSERT INTO native_challenges(challenge_id,secret_digest,device_id,purpose,created_at,expires_at,used_at,receipt) VALUES('nc1',?,'dev1','renew',?,?,NULL,NULL)", H, NOW, NOW + 1);
  run("INSERT INTO native_exchanges(exchange_id,secret_digest,owner_id,credential_id,provider_identity_id,generation,challenge,redirect_uri,created_at,expires_at,client_kind,source_device_id) VALUES('nx1',?,'owner',NULL,'one',0,?,'r',?,?,'android','web1')", H, CH, NOW, NOW + 1);
  run("INSERT INTO native_keys(device_id,public_key,created_at) VALUES('dev1',?,?)", PK, NOW);
  run("INSERT INTO passkey_add_authorizations(auth_id,secret_digest,owner_id,device_id,generation,approver_credential_id,approver_key_id,created_at,expires_at) VALUES('pa1',?,'owner','dev1',0,'cred',NULL,?,?)", H, NOW, NOW + 1);
  run("INSERT INTO realtime_tickets(ticket_id,secret_digest,owner_id,device_id,generation,created_at,expires_at,close_at) VALUES('rt1',?,'owner','dev1',0,?,?,?)", H, NOW, NOW + 2, NOW + 3);
  run("INSERT INTO rule_intents(intent_id,owner_id,device_id,generation,operation,subject_id,source_id,entry_id,entry_revision,subject_json,action_digest,created_at,expires_at,consumed_at,retired_at,result_expires_at) VALUES('ri1','owner','dev1',0,'review','sub',NULL,'entry',1,'{}',?,?,?,NULL,NULL,?)", H, NOW, NOW + 1, NOW + 1);
}
test('0071 preserves every affected table row-for-row on a populated database, with triggers and clean FK check', () => {
  const db = database(':memory:', { skip: ['0071_desktop_client_kind.sql', '0072_share_by_email.sql', '0073_exchange_outcomes.sql', '0075_phone_signin.sql', '0076_phone_exchange_replay.sql', '0080_phone_signin_scan_approval.sql', '0082_opaque_email_addresses.sql', '0086_cascade_owner_references.sql'] });
  try {
    seed(db.sqlite);
    const before = Object.fromEntries(AFFECTED.map(t => [t, db.sqlite.prepare('SELECT * FROM ' + t).all()]));
    for (const t of AFFECTED) assert.ok(before[t].length >= 1, t + ' populated before migration');
    db.migrate('0071_desktop_client_kind.sql');
    for (const t of AFFECTED) assert.deepEqual(db.sqlite.prepare('SELECT * FROM ' + t).all(), before[t], t + ' row content identical after 0071');
    assert.deepEqual(db.sqlite.prepare('PRAGMA foreign_key_check').all(), [], 'no dangling references');
    const triggers = new Set(db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='trigger'").all().map(r => r.name));
    assert.ok(triggers.has('realtime_device_revoke') && triggers.has('realtime_ticket_activity'), 'rebuilt-table triggers recreated');
    // The rebuilt CHECKs actually widened: a desktop row is accepted, an unknown kind is still refused.
    db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES('dev2','owner',NULL,'one',0,'desktop',?,?,?)").run(NOW, NOW, NOW + 1);
    assert.throws(() => db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES('dev3','owner',NULL,'one',0,'bogus',?,?,?)").run(NOW, NOW, NOW + 1));
    assert.equal(db.sqlite.prepare("SELECT client_kind k FROM native_exchanges WHERE exchange_id='nx1'").get().k, 'android', 'existing rows keep their kind');
  } finally { db.sqlite.close(); }
});

test('0075 preserves every affected table row-for-row on a populated database, with triggers, clean FK check and the widened method CHECK', () => {
  const db = database(':memory:', { skip: ['0075_phone_signin.sql', '0076_phone_exchange_replay.sql', '0080_phone_signin_scan_approval.sql'] });
  try {
    seed(db.sqlite);
    const affected = AFFECTED.filter(t => t !== 'native_exchanges');
    const before = Object.fromEntries(affected.map(t => [t, db.sqlite.prepare('SELECT * FROM ' + t).all()]));
    db.migrate('0075_phone_signin.sql');db.migrate('0076_phone_exchange_replay.sql');db.migrate('0080_phone_signin_scan_approval.sql');
    for (const t of affected) {
      let rows = db.sqlite.prepare('SELECT * FROM ' + t).all();
      if (t === 'device_sessions') rows = rows.map(r => { assert.equal(r.delegation_id, null, 'existing rows carry no delegation'); const rest = Object.assign(Object.create(null), r); delete rest.delegation_id; return rest; });
      assert.deepEqual(rows, before[t], t + ' row content identical after 0075');
    }
    assert.deepEqual(db.sqlite.prepare('PRAGMA foreign_key_check').all(), [], 'no dangling references');
    const triggers = new Set(db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='trigger'").all().map(r => r.name));
    assert.ok(triggers.has('realtime_device_revoke') && triggers.has('realtime_ticket_activity'), 'rebuilt-table triggers recreated');
    // Exactly one method arm: delegation rows are accepted, double-arm and no-arm rows are refused.
    db.sqlite.prepare("INSERT INTO phone_signin_requests(request_id,number_digest,sealed_number,request_key_jwk,pkce_challenge,status,created_at,expires_at) VALUES('r1',?,?,?,?,'pending',?,?)").run(H, 'sealed', '{}', CH, NOW, NOW + 1);
    db.sqlite.prepare("INSERT INTO phone_signin_delegations(delegation_id,request_id,owner_id,generation,approving_kind,approving_credential_id,created_at) VALUES('del1','r1','owner',0,'passkey','cred',?)").run(NOW);
    db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,delegation_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES('dev4','owner','del1',0,'web',?,?,?)").run(NOW, NOW, NOW + 1);
    assert.throws(() => db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES('dev5','owner',0,'web',?,?,?)").run(NOW, NOW, NOW + 1), 'no method arm is refused');
    assert.throws(() => db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,credential_id,provider_identity_id,delegation_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES('dev6','owner',NULL,'one','del1',0,'web',?,?,?)").run(NOW, NOW, NOW + 1), 'two method arms are refused');
  } finally { db.sqlite.close(); }
});
