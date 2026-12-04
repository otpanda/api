import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
const NOW=1800000000000,FILE='0087_entry_domain_values.sql';
function old(){
 const db=database(':memory:',{skip:[FILE]}),q=(sql,...a)=>db.sqlite.prepare(sql).run(...a),all=(sql,...a)=>db.sqlite.prepare(sql).all(...a);
 for(const id of ['u1','u2'])q('INSERT INTO accounts VALUES (?,?)',id,NOW);
 for(const e of ['e1','e2','e3'])q("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'u1','service','L',?)",e,NOW);
 return {db,q,all};
}
test('0087 copies every valid list, keeps empty lists, skips corrupt rows and rows whose entry or viewer is gone',()=>{
 const {db,q,all}=old();
 q("INSERT INTO entry_domain_associations VALUES ('u1','e1',?)",JSON.stringify(['b.example.com','a.example.com']));
 q("INSERT INTO entry_domain_associations VALUES ('u2','e1',?)",JSON.stringify(['other.example.org']));
 q("INSERT INTO entry_domain_associations VALUES ('u1','e2','[]')");
 q("INSERT INTO entry_domain_associations VALUES ('u1','e3','not json')");
 q("INSERT INTO entry_domain_associations VALUES ('u1','e3x','[\"x.example.com\"]')");
 db.sqlite.exec('PRAGMA foreign_keys=OFF');
 q("INSERT INTO entry_domain_associations VALUES ('ghost','e1','[\"g.example.com\"]')");
 db.sqlite.exec('PRAGMA foreign_keys=ON');
 db.migrate(FILE);
 assert.deepEqual(all('SELECT viewer_id,entry_id FROM entry_domain_associations ORDER BY 1,2').map(r=>r.viewer_id+'/'+r.entry_id),['u1/e1','u1/e2','u2/e1']);
 assert.deepEqual(all("SELECT domain FROM entry_domain_values WHERE viewer_id='u1' AND entry_id='e1' ORDER BY domain").map(r=>r.domain),['a.example.com','b.example.com']);
 assert.deepEqual(all("SELECT domain FROM entry_domain_values WHERE viewer_id='u2'").map(r=>r.domain),['other.example.org']);
 assert.equal(all("SELECT * FROM entry_domain_values WHERE entry_id='e2'").length,0);
 assert.equal(all("SELECT name FROM sqlite_master WHERE name IN ('entry_domains_delete','_bak_entry_domain_associations')").length,0);
 assert.equal(all('PRAGMA foreign_key_check').length,0);
 assert.ok(!all('PRAGMA table_info(entry_domain_associations)').some(c=>c.name==='domains_json'));
 db.sqlite.close();
});
test('after 0087 deleting an entry, an account or an association removes the domain rows with real cascades',()=>{
 const {db,q,all}=old();db.migrate(FILE);
 const add=(v,e,d)=>{q('INSERT OR IGNORE INTO entry_domain_associations VALUES (?,?)',v,e);q('INSERT INTO entry_domain_values VALUES (?,?,?)',v,e,d);};
 add('u1','e1','a.example.com');add('u1','e1','b.example.com');add('u2','e2','c.example.com');add('u1','e3','d.example.com');
 q("DELETE FROM entries WHERE entry_id='e1'");
 assert.deepEqual(all('SELECT entry_id,domain FROM entry_domain_values ORDER BY 2').map(r=>r.entry_id+':'+r.domain),['e2:c.example.com','e3:d.example.com']);
 q("DELETE FROM accounts WHERE owner_id='u2'");
 assert.deepEqual(all('SELECT domain FROM entry_domain_values').map(r=>r.domain),['d.example.com']);
 q("DELETE FROM entry_domain_associations WHERE entry_id='e3'");
 assert.equal(all('SELECT * FROM entry_domain_values').length,0);
 assert.throws(()=>q("INSERT INTO entry_domain_values VALUES ('u1','e3','orphan.example.com')"));
 db.sqlite.close();
});
