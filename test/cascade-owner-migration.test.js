import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
const NOW=1800000000000,FILE='0086_cascade_owner_references.sql';
const TABLES=['recovery_code_jobs','device_key_receipts','native_exchange_outcomes','realtime_tickets'];
function old(){
 const db=database(':memory:',{skip:[FILE]}),q=(sql,...a)=>db.sqlite.prepare(sql).run(...a),n=(t)=>db.sqlite.prepare(`SELECT count(*) n FROM ${t}`).get().n;
 for(const id of ['u1','u2'])q('INSERT INTO accounts VALUES (?,?)',id,NOW);
 q("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES('c1','u1','pk',0,'[]','singleDevice',0,?)",NOW);
 const dev=(id,o)=>q("INSERT INTO device_sessions(device_id,owner_id,credential_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES (?,?,'c1',1,'web',?,?,?)",id,o,NOW,NOW,NOW+9e6);
 dev('d1','u1');
 const seed=(o)=>{
  q("INSERT INTO device_key_receipts VALUES (?,?,'d1','k','enroll',?,?,?,'{}',?,?)",'dk'+o,o,'a'.repeat(64),'b'.repeat(64),'c'.repeat(64),NOW,NOW+1000);
  q("INSERT INTO native_exchange_outcomes VALUES (?,'s','c','r','rk','d1','android',?,'none',NULL,NULL,NULL,?,?)",'ne'+o,o,NOW,NOW+1000);
  q("INSERT INTO realtime_tickets VALUES (?,?,?,'d1',1,?,?,?)",'rt'+o,'e'.repeat(64),o,NOW,NOW+1000,NOW+2000);
 };
 return {db,q,n,seed,dev};
}
test('0086 keeps every real row, keeps indexes and the ticket trigger',()=>{
 const {db,q,n,seed}=old();
 seed('u1');
 q("INSERT INTO recovery_code_jobs(job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at,code_id) VALUES('j1','u1','recovery-request','b','e',?,?,'code')",NOW,NOW+1000);
 q("INSERT INTO recovery_code_jobs(job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at) VALUES('j2',NULL,'decoy','b','e',?,?)",NOW,NOW+1000);
 const before=Object.fromEntries(TABLES.map(t=>[t,db.sqlite.prepare(`SELECT * FROM ${t} ORDER BY 1`).all()]));
 db.migrate(FILE);
 for(const t of TABLES)assert.deepEqual(db.sqlite.prepare(`SELECT * FROM ${t} ORDER BY 1`).all(),before[t],t);
 const names=db.sqlite.prepare("SELECT name FROM sqlite_master").all().map(x=>x.name);
 for(const x of ['recovery_code_jobs_pending','recovery_code_jobs_expiry','device_key_receipts_expiry','realtime_tickets_device','realtime_tickets_expiry','realtime_ticket_activity'])assert.ok(names.includes(x),x);
 assert.equal(names.filter(x=>x.startsWith('_bak_')).length,0);
 q("INSERT INTO realtime_tickets VALUES ('rt2',?,'u1','d1',1,?,?,?)",'f'.repeat(64),NOW,NOW+1000,NOW+2000);
 assert.ok(db.sqlite.prepare("SELECT last_ticket_at FROM realtime_activity WHERE account_id='u1'").get(),'ticket trigger still records activity');
 assert.equal(db.sqlite.prepare('PRAGMA foreign_key_check').all().length,0);
 db.sqlite.close();
});
test('0086 leaves behind rows whose account is already gone instead of failing',()=>{
 const {db,q,n,seed}=old();
 seed('u1');
 db.sqlite.exec('PRAGMA foreign_keys=OFF');
 seed('ghost');
 q("INSERT INTO recovery_code_jobs(job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at,code_id) VALUES('jg','ghost','recovery-request','b','e',?,?,'code')",NOW,NOW+1000);
 db.sqlite.exec('PRAGMA foreign_keys=ON');
 db.migrate(FILE);
 for(const t of ['device_key_receipts','native_exchange_outcomes','realtime_tickets'])assert.equal(n(t),1,t);
 assert.equal(n('recovery_code_jobs'),0);
 db.sqlite.close();
});
test('after 0086 deleting an account removes these rows too',()=>{
 const {db,q,n,seed,dev}=old();
 dev('d2','u2');
 seed('u1');
 q("INSERT INTO device_key_receipts VALUES ('dk2','u2','d2','k','enroll',?,?,?,'{}',?,?)",'a'.repeat(64),'b'.repeat(64),'c'.repeat(64),NOW,NOW+1000);
 q("INSERT INTO recovery_code_jobs(job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at,code_id) VALUES('j1','u1','recovery-request','b','e',?,?,'code')",NOW,NOW+1000);
 q("INSERT INTO recovery_code_jobs(job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at) VALUES('j2',NULL,'decoy','b','e',?,?)",NOW,NOW+1000);
 db.migrate(FILE);
 q("DELETE FROM accounts WHERE owner_id='u1'");
 for(const t of ['native_exchange_outcomes','realtime_tickets'])assert.equal(n(t),0,t);
 assert.deepEqual(db.sqlite.prepare('SELECT challenge_id FROM device_key_receipts').all().map(x=>x.challenge_id),['dk2']);
 assert.deepEqual(db.sqlite.prepare('SELECT job_id FROM recovery_code_jobs').all().map(x=>x.job_id),['j2'],'decoy job has no owner and stays');
 assert.equal(db.sqlite.prepare('PRAGMA foreign_key_check').all().length,0);
 db.sqlite.close();
});
