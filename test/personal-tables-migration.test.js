import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {PersonalOrganizationStore} from '../src/personal-organization.js';
const NOW=1800000000000,FILE='0084_personal_tables.sql',STAMPS='0095_personal_tag_edit_stamps.sql';
// 0098 adds triggers on personal_tags, which 0084 creates, so an upgrade test that starts before 0084 has
// to apply it after: the same file order the loop uses, just deferred with the file it depends on.
const VERSIONS='0098_area_versions.sql';
function migrateOrganization(db){db.migrate(FILE);db.migrate(STAMPS);db.migrate(VERSIONS);}
function old(){
 const db=database(':memory:',{skip:[FILE,STAMPS,VERSIONS]}),q=(sql,...a)=>db.sqlite.prepare(sql).run(...a);
 for(const id of ['u1','u2','u3'])q('INSERT INTO accounts VALUES (?,?)',id,NOW);
 for(const e of ['e1','e2','e3'])q("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'u1','service','L',?)",e,NOW);
 return {db,q};
}
test('0084 copies tags and pins out of old documents, skips gone entries, keeps newer rows, drops the document',async()=>{
 const {db,q}=old();
 const doc={tags:[{id:'t1',label:'Work'},{id:'t2',label:'Home'}],entries:[{entryId:'e1',pinned:true,tagIds:['t1','t2']},{entryId:'e2',pinned:false,tagIds:['t2']},{entryId:'deleted',pinned:true,tagIds:['t1']}]};
 q("INSERT INTO personal_organization(viewer_id,revision,document,updated_at) VALUES ('u1',4,?,?)",JSON.stringify(doc),NOW-1000);
 q("INSERT INTO personal_organization(viewer_id,revision,document,updated_at) VALUES ('u2',0,'{\"tags\":[],\"entries\":[]}',?)",NOW);
 // A newer per-field edit recorded before the migration must survive.
 q("INSERT INTO workspace_metadata_winners VALUES ('u1','e1','pinned','false',?,'dev','op',?)",NOW+5,NOW+5);
 migrateOrganization(db);
 const store=new PersonalOrganizationStore(db,{clock:()=>NOW});
 const got=await store.read('u1');
 assert.equal(got.revision,4);
 assert.deepEqual(got.tags,[{id:'t1',label:'Work'},{id:'t2',label:'Home'}]);
 for(const row of db.sqlite.prepare("SELECT edited_at,edit_device,edit_operation FROM personal_tags WHERE viewer_id='u1'").all()){
  assert.equal(row.edited_at,NOW-1000);assert.equal(row.edit_device,'server');assert.equal(row.edit_operation,'pre_sync');
 }
 assert.deepEqual(got.entries,[{entryId:'e1',pinned:false,tagIds:['t1','t2']},{entryId:'e2',pinned:false,tagIds:['t2']}]);
 assert.deepEqual(await store.read('u2'),{revision:0,tags:[],entries:[]});
 assert.equal(db.sqlite.prepare("SELECT count(*) n FROM workspace_metadata_winners WHERE entry_id='deleted'").get().n,0);
 const cols=db.sqlite.prepare('PRAGMA table_info(personal_organization)').all().map(c=>c.name);
 assert.deepEqual(cols,['viewer_id','revision','updated_at','operation']);
 assert.equal(db.sqlite.prepare('PRAGMA foreign_key_check').all().length,0);
 db.sqlite.close();
});
test('after 0084 deleting an entry or a tag leaves nothing dangling',async()=>{
 const {db,q}=old();migrateOrganization(db);
 const store=new PersonalOrganizationStore(db,{clock:()=>NOW});
 const doc={tags:[{id:'t1',label:'Work'}],entries:[{entryId:'e1',pinned:true,tagIds:['t1']},{entryId:'e2',pinned:true,tagIds:[]}]};
 assert.deepEqual(await store.replace('u1',0,doc),{ok:true,revision:1});
 q("DELETE FROM entries WHERE entry_id='e2'");
 assert.deepEqual((await store.read('u1')).entries,[{entryId:'e1',pinned:true,tagIds:['t1']}]);
 assert.equal(db.sqlite.prepare("SELECT count(*) n FROM workspace_metadata_winners WHERE entry_id='e2'").get().n,0);
 assert.deepEqual(await store.replace('u1',1,{tags:[],entries:[{entryId:'e1',pinned:true,tagIds:[]}]}),{ok:true,revision:2});
 assert.equal(db.sqlite.prepare("SELECT count(*) n FROM workspace_metadata_winners WHERE field LIKE 'tag/%' AND value='true'").get().n,0);
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM personal_tags').get().n,0);
 assert.deepEqual((await store.read('u1')).entries,[{entryId:'e1',pinned:true,tagIds:[]}]);
 q("DELETE FROM accounts WHERE owner_id='u1'");
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM personal_organization').get().n,0);
 db.sqlite.close();
});
test('a save with many pins and tags stays within a small fixed number of queries',async()=>{
 const {db,q}=old();migrateOrganization(db);
 for(let i=0;i<120;i++)q("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'u1','service','L',?)",'x'+i,NOW);
 let batchSize=0;const real=db.batch.bind(db);db.batch=async s=>{batchSize=Math.max(batchSize,s.length);return real(s);};
 const store=new PersonalOrganizationStore(db,{clock:()=>NOW});
 const doc={tags:[{id:'a',label:'A'},{id:'b',label:'B'}],entries:Array.from({length:120},(_,i)=>({entryId:'x'+i,pinned:true,tagIds:['a','b']}))};
 assert.equal((await store.replace('u1',0,doc)).ok,true);
 assert.ok(batchSize<=10,'batch size '+batchSize);
 assert.equal((await store.read('u1')).entries.length,120);
 db.sqlite.close();
});
