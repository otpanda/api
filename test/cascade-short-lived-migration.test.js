import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
// 0092 is skipped too: it ALTERs the same table, so applying it before 0085's rebuild would misrepresent production order (0085 ran first).
const NOW=1800000000000,FILE='0085_cascade_short_lived_references.sql',LATER='0092_web_login_platform.sql';
function old(){
 const db=database(':memory:',{skip:[FILE,LATER]}),q=(sql,...a)=>db.sqlite.prepare(sql).run(...a),get=(sql,...a)=>db.sqlite.prepare(sql).get(...a);
 for(const id of ['u1','u2'])q('INSERT INTO accounts VALUES (?,?)',id,NOW);
 q("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e1','u1','custom-totp','L',?)",NOW);
 q("INSERT INTO sources(source_id,owner_id,kind,label,created_at) VALUES ('src','u1','gmail','mail',?)",NOW);
 q("INSERT INTO services(service_id,name) VALUES ('sv','Service'),('custom-totp','Custom')");
 for(const [c,o] of [['c1','u1'],['c2','u1'],['c3','u2']])q('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)',c,o,'pk',0,'[]','singleDevice',0,NOW);
 for(const [h,o,c] of [['h1','u1','c1'],['h2','u1','c2'],['h3','u2','c3']])q("INSERT INTO web_login_handoffs (handoff_id,secret_digest,binding_digest,owner_id,credential_id,generation,verified_at,challenge,state,created_at,expires_at) VALUES (?,'s','b',?,?,1,?,'ch','new',?,?)",h,o,c,NOW,NOW,NOW+1000);
 q("INSERT INTO service_routes(route_id,owner_id,service_id,source_id,origin_kind,origin_value,entry_id,account_hint,phrase,created_at,paused_at) VALUES ('r1','u1','sv','src','email_address','a@b.test','e1','me','pay',?,?)",NOW,NOW+7);
 q("INSERT INTO service_routes(route_id,owner_id,service_id,source_id,origin_kind,origin_value,entry_id,account_hint,phrase,created_at) VALUES ('r2','u1','custom-totp','src','email_domain','b.test',NULL,NULL,NULL,?)",NOW);
 return {db,q,get};
}
test('0085 keeps every handoff and route, and keeps their indexes and triggers',()=>{
 const {db,q,get}=old();
 const before=db.sqlite.prepare('SELECT * FROM service_routes ORDER BY route_id').all();
 const hb=db.sqlite.prepare('SELECT * FROM web_login_handoffs ORDER BY handoff_id').all();
 db.migrate(FILE);
 assert.deepEqual(db.sqlite.prepare('SELECT * FROM service_routes ORDER BY route_id').all(),before);
 assert.deepEqual(db.sqlite.prepare('SELECT * FROM web_login_handoffs ORDER BY handoff_id').all(),hb);
 const names=db.sqlite.prepare("SELECT name FROM sqlite_master WHERE tbl_name IN ('service_routes','web_login_handoffs')").all().map(x=>x.name);
 for(const n of ['routes_source','service_routes_unique','realtime_routes_insert','realtime_routes_update','realtime_routes_delete','web_login_handoffs_expiry'])assert.ok(names.includes(n),n);
 assert.equal(db.sqlite.prepare("SELECT count(*) n FROM sqlite_master WHERE name LIKE '_bak_%'").get().n,0);
 assert.equal(db.sqlite.prepare('PRAGMA foreign_key_check').all().length,0);
 db.sqlite.close();
});
test('0085 drops rows that already point at a deleted parent instead of failing',()=>{
 const {db,q}=old();
 db.sqlite.exec('PRAGMA foreign_keys=OFF');
 q("INSERT INTO web_login_handoffs (handoff_id,secret_digest,binding_digest,owner_id,credential_id,generation,verified_at,challenge,state,created_at,expires_at) VALUES ('hx','s','b','u1','gone',1,?,'ch','new',?,?)",NOW,NOW,NOW+1000);
 q("INSERT INTO service_routes(route_id,owner_id,service_id,source_id,origin_kind,origin_value,created_at) VALUES ('rx','u1','gone','src','email_domain','x.test',?)",NOW);
 db.sqlite.exec('PRAGMA foreign_keys=ON');
 db.migrate(FILE);
 assert.deepEqual(db.sqlite.prepare('SELECT handoff_id FROM web_login_handoffs ORDER BY 1').all().map(x=>x.handoff_id),['h1','h2','h3']);
 assert.deepEqual(db.sqlite.prepare('SELECT route_id FROM service_routes ORDER BY 1').all().map(x=>x.route_id),['r1','r2']);
 db.sqlite.close();
});
test('after 0085 removing a passkey or a service removes its handoffs and routes instead of failing',()=>{
 const {db,q,get}=old();
 db.migrate(FILE);
 q("DELETE FROM passkey_credentials WHERE credential_id='c1'");
 assert.deepEqual(db.sqlite.prepare('SELECT handoff_id FROM web_login_handoffs ORDER BY 1').all().map(x=>x.handoff_id),['h2','h3']);
 q("DELETE FROM services WHERE service_id='sv'");
 assert.deepEqual(db.sqlite.prepare('SELECT route_id FROM service_routes ORDER BY 1').all().map(x=>x.route_id),['r2']);
 assert.ok(get("SELECT count(*) n FROM realtime_outbox WHERE kind='account'").n>=1,'route delete still queues a realtime update');
 q("DELETE FROM accounts WHERE owner_id='u1'");
 assert.equal(get('SELECT count(*) n FROM web_login_handoffs').n,1);
 assert.equal(get('SELECT count(*) n FROM service_routes').n,0);
 assert.equal(db.sqlite.prepare('PRAGMA foreign_key_check').all().length,0);
 db.sqlite.close();
});
