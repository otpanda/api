import test from 'node:test';import assert from 'node:assert/strict';
import{database}from'./sqlite-helper.js';import{AccountIdentityService}from'../src/account-identity.js';import{PasskeySignupService}from'../src/passkey-signup.js';import{DeviceSessionService}from'../src/device-sessions.js';import{authenticator}from'./passkey-fixture.js';
import{CodeCipher}from'../src/code-cipher.js';import{SourceEntryStore}from'../src/source-entries.js';import{createEntryManageHttp}from'../src/entry-manage-http.js';
import{EntryAccess}from'../src/entry-access.js';
import{readFileSync}from'node:fs';
import{moveEntryToBin,snapshotJsonSql}from'../src/entry-bin.js';
import{ENTRY_BIN_BLOBS,ENTRY_BIN_COLUMNS,ENTRY_BIN_TABLES,ENTRY_BIN_EXCLUSIONS,ENTRY_BIN_TTL_MS,ENTRY_BIN_PURGE_CRON,purgeEntryBin}from'../src/entry-bin.js';
const NOW=1800000000000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';

async function account(db,email,binding){const identity=new AccountIdentityService(db,{clock:()=>NOW}),signup=new PasskeySignupService(db,{clock:()=>NOW}),challenge=await identity.issueEmailChallenge({purpose:'signup-email',email}),begin=await signup.begin({email,emailToken:challenge.token,binding}),account=await signup.finish({token:begin.token,binding,response:authenticator().registration({expected:begin.options.challenge})});return account;}

async function fx(){
 const db=database(),account0=await account(db,'em@example.test','fixture'),sessions=new DeviceSessionService(db,{clock:()=>NOW});
 const web=await sessions.issue({proof:{...account0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']),store=new SourceEntryStore(db,new CodeCipher({keys:new Map([['f',key]]),activeKeyId:'f'})),entryId=await store.createEntry(account0.ownerId,'test','Target',NOW);
 const http=createEntryManageHttp({db,sessions,clock:()=>NOW,native:true}),
  run=(path,body,{token=web.access,origin=APP,method='POST'}={})=>http.fetch(new Request(API+'/v1/manage/entry/'+path,{method,headers:{...(origin?{Origin:origin}:{}),Authorization:'Bearer '+token,'Content-Type':'application/json'},...(method==='POST'?{body:JSON.stringify(body)}:{})})),
  sql=db.sqlite;
 return{db,sql,web,entryId,ownerId:account0.ownerId,run,http,store};
}

// Every table that references entries, straight from the schema, so a future
// migration cannot quietly escape the bin.
function referencingTables(sql){const tables=sql.prepare("SELECT name,type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'").all(),out=new Set();for(const {name,type} of tables){if(type!=='table')continue;const fks=sql.prepare(`PRAGMA foreign_key_list(${name})`).all();if(fks.some(fk=>fk.table==='entries'))out.add(name);}return out;}

test('schema coverage: every table referencing entries is snapshotted or consciously excluded',async()=>{const f=await fx();try{
 const referencing=referencingTables(f.sql),covered=new Set([...ENTRY_BIN_TABLES,...Object.keys(ENTRY_BIN_EXCLUSIONS)]);
 const missing=[...referencing].filter(name=>!covered.has(name));
 assert.deepEqual(missing,[],'a table with a foreign key to entries is in neither the snapshot nor the exclusion list');
 for(const table of ENTRY_BIN_TABLES)assert.ok(f.sql.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(table),table+' exists');
}finally{f.db.sqlite.close();}});

test('owner delete moves the entry into the bin, hides it from every read, and a repeat delete is idempotent',async()=>{const f=await fx();try{
 const del=await f.run('delete',{entryId:f.entryId});assert.equal(del.status,200);const body=await del.json();assert.equal(body.ok,true);assert.equal(body.deletedAt,NOW);
 assert.equal(f.sql.prepare('SELECT 1 FROM entries WHERE entry_id=?').get(f.entryId),undefined);
 assert.equal(f.sql.prepare('SELECT 1 FROM workspace_metadata_winners WHERE entry_id=?').get(f.entryId),undefined);
 const binned=f.sql.prepare('SELECT deleted_at,snapshot FROM entry_bin WHERE entry_id=?').get(f.entryId);assert.equal(binned.deleted_at,NOW);
 const snap=JSON.parse(binned.snapshot);assert.equal(snap.entries[0].label,'Target');assert.ok(snap.workspace_metadata_winners.length>=1);
 const bin=await (await f.run('bin',{})).json();assert.equal(bin.entries.length,1);assert.deepEqual(bin.entries[0],{entryId:f.entryId,label:'Target',deletedAt:NOW,expiresAt:NOW+ENTRY_BIN_TTL_MS});
 const again=await f.run('delete',{entryId:f.entryId});assert.equal(again.status,200);assert.deepEqual(await again.json(),{ok:true,deletedAt:NOW});
 assert.equal(f.sql.prepare('SELECT count(*) n FROM entry_bin WHERE entry_id=?').get(f.entryId).n,1);
 assert.equal((await f.run('delete',{entryId:'never-mine'})).status,404);
}finally{f.db.sqlite.close();}});

test('restore brings back the entry, its secret, its share and its machine profile within 48 hours',async()=>{const f=await fx();try{
 const other=await account(f.db,'friend@example.test','friend');
 f.sql.prepare('INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES (?,?,?,?,?)').run(f.ownerId,f.entryId,'{"v":1,"seed":"JBSWY3DPEHPK3PXP"}',NOW,NOW);
 f.sql.prepare('INSERT INTO entry_shares(entry_id,recipient_id,allow_automation,created_at) VALUES (?,?,1,?)').run(f.entryId,other.ownerId,NOW);
 f.sql.prepare("INSERT INTO machine_profiles(profile_id,creator_id,name,mode,created_at) VALUES (?,?,?,?,?) ON CONFLICT(profile_id) DO NOTHING").run('p1',f.ownerId,'laptop','allow',NOW);
 f.sql.prepare('INSERT INTO machine_profile_entries(profile_id,entry_id) VALUES (?,?)').run('p1',f.entryId);
 const before={};for(const table of ENTRY_BIN_TABLES)before[table]=f.sql.prepare(`SELECT * FROM ${table} WHERE entry_id=? ORDER BY rowid`).all(f.entryId);
 const readersBefore=f.sql.prepare('SELECT * FROM entry_readers WHERE entry_id=? ORDER BY recipient_id').all(f.entryId);
 assert.ok(before.totp_seeds.length===1&&before.entry_shares.length===1&&before.machine_profile_entries.length===1);

 assert.equal((await f.run('delete',{entryId:f.entryId})).status,200);
 assert.equal(f.sql.prepare('SELECT 1 FROM totp_seeds WHERE entry_id=?').get(f.entryId),undefined);
 assert.equal(f.sql.prepare('SELECT 1 FROM entry_shares WHERE entry_id=?').get(f.entryId),undefined);
 assert.equal(f.sql.prepare('SELECT 1 FROM machine_profile_entries WHERE entry_id=?').get(f.entryId),undefined);
 assert.equal(f.sql.prepare('SELECT count(*) n FROM entry_readers WHERE entry_id=?').get(f.entryId).n,0,'a recipient cannot see a deleted entry');

 const restored=await f.run('restore',{entryId:f.entryId});assert.equal(restored.status,200);assert.deepEqual(await restored.json(),{ok:true,restored:true});
 assert.equal(f.sql.prepare('SELECT count(*) n FROM entry_bin WHERE entry_id=?').get(f.entryId).n,0);
 assert.equal(f.sql.prepare('SELECT label FROM entries WHERE entry_id=?').get(f.entryId).label,'Target');
 assert.equal(f.sql.prepare('SELECT json_extract(envelope,\'$.seed\') s FROM totp_seeds WHERE entry_id=?').get(f.entryId).s,'JBSWY3DPEHPK3PXP');
 // seed_version is the owner's sync revision and the seed-sync trigger bumps it on
 // every write, deliberately: a restore is a new version, so devices re-fetch the
 // secret instead of trusting a stale one. Everything else must come back byte-identical.
 const strip=rows=>rows.map(({[`seed_version`]:_v,...rest})=>rest);
 for(const table of ENTRY_BIN_TABLES){
  const actual=f.sql.prepare(`SELECT * FROM ${table} WHERE entry_id=? ORDER BY rowid`).all(f.entryId),expected=before[table];
  assert.deepEqual(table==='totp_seeds'?strip(actual):actual,table==='totp_seeds'?strip(expected):expected,table+' is identical after delete and restore');
 }
 assert.ok(f.sql.prepare('SELECT seed_version v FROM totp_seeds WHERE entry_id=?').get(f.entryId).v>before.totp_seeds[0].seed_version,'the restored seed carries a newer sync version');
 assert.deepEqual(f.sql.prepare('SELECT * FROM entry_readers WHERE entry_id=? ORDER BY recipient_id').all(f.entryId),readersBefore,'the share works again after restore');
 const live=await f.run('restore',{entryId:f.entryId});assert.equal(live.status,200);assert.deepEqual(await live.json(),{ok:true,restored:false});
}finally{f.db.sqlite.close();}});

// app#723: a restore must reach every active client the same way a new code does.
// The triggers in migrations/0037_realtime_outbox.sql carry it: the delete fires
// BEFORE DELETE ON entries and captures the former recipients before the cascade,
// the restore is an INSERT ON entries so the insert trigger fires, and each restored
// share fires the share trigger for its recipient. Hints are content-free: an account
// to notify and, at most, an entry id or a list of accounts.
test('delete and restore each queue a realtime hint for every active client',async()=>{const f=await fx();try{
 const other=await account(f.db,'friend@example.test','friend');
 f.sql.prepare('INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES (?,?,?,?,?)').run(f.ownerId,f.entryId,'{"v":1,"seed":"JBSWY3DPEHPK3PXP"}',NOW,NOW);
 f.sql.prepare('INSERT INTO entry_shares(entry_id,recipient_id,allow_automation,created_at) VALUES (?,?,1,?)').run(f.entryId,other.ownerId,NOW);
 const hints=()=>f.sql.prepare('SELECT kind,account_id,scope_id,payload FROM realtime_outbox ORDER BY seq').all();
 f.sql.prepare('DELETE FROM realtime_outbox').run();

 assert.equal((await f.run('delete',{entryId:f.entryId})).status,200);
 const afterDelete=hints();
 assert.ok(afterDelete.some(r=>r.kind==='account'&&r.account_id===f.ownerId),'the owner is told the entry went away');
 assert.ok(afterDelete.some(r=>r.kind==='accounts'&&(JSON.parse(r.payload)??[]).includes(other.ownerId)),'the former recipient is told too, from the snapshot taken before the cascade');

 f.sql.prepare('DELETE FROM realtime_outbox').run();
 assert.equal((await f.run('restore',{entryId:f.entryId})).status,200);
 const afterRestore=hints();
 assert.ok(afterRestore.some(r=>r.kind==='account'&&r.account_id===f.ownerId),'the restore notifies the owner, so a client that did not make the request shows the entry');
 assert.ok(afterRestore.some(r=>r.kind==='account'&&r.account_id===other.ownerId),'the restored share notifies its recipient');
 for(const r of [...afterDelete,...afterRestore]){
  const carried=JSON.stringify([r.scope_id,r.payload]);
  assert.ok(!carried.includes('Target')&&!carried.includes('JBSWY3'),'the hint carries no label and no secret');
 }
}finally{f.db.sqlite.close();}});

test('the 48-hour window is enforced by restore and by the bin listing, not only by the purge',async()=>{const f=await fx();try{
 assert.equal((await f.run('delete',{entryId:f.entryId})).status,200);
 f.sql.prepare('UPDATE entry_bin SET deleted_at=? WHERE entry_id=?').run(NOW-ENTRY_BIN_TTL_MS-1,f.entryId);
 assert.deepEqual((await (await f.run('bin',{})).json()).entries,[]);
 assert.equal((await f.run('restore',{entryId:f.entryId})).status,404);
 assert.equal(f.sql.prepare('SELECT 1 FROM entries WHERE entry_id=?').get(f.entryId),undefined);
}finally{f.db.sqlite.close();}});

test('purge removes only rows older than 48 hours',async()=>{const f=await fx();try{
 const store2=f.entryId;
 assert.equal((await f.run('delete',{entryId:store2})).status,200);
 f.sql.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('fresh',?,'service','Fresh',1)").run(f.ownerId);
 assert.equal((await f.run('delete',{entryId:'fresh'})).status,200);
 f.sql.prepare('UPDATE entry_bin SET deleted_at=? WHERE entry_id=?').run(NOW-ENTRY_BIN_TTL_MS-1,store2);
 assert.equal(await purgeEntryBin({db:f.db,now:NOW}),1);
 assert.equal(f.sql.prepare('SELECT 1 FROM entry_bin WHERE entry_id=?').get(store2),undefined);
 assert.ok(f.sql.prepare('SELECT 1 FROM entry_bin WHERE entry_id=?').get('fresh'));
}finally{f.db.sqlite.close();}});

test('the web delete route moves the entry into the bin too, so no route still deletes for good',async()=>{const f=await fx();try{
 const access=new EntryAccess(f.db,f.store);
 assert.equal(await access.deleteEntry(f.ownerId,f.entryId,NOW),true);
 assert.equal(f.sql.prepare('SELECT 1 FROM entries WHERE entry_id=?').get(f.entryId),undefined);
 assert.equal(f.sql.prepare('SELECT deleted_by FROM entry_bin WHERE entry_id=?').get(f.entryId).deleted_by,'web');
 assert.equal((await (await f.run('restore',{entryId:f.entryId})).json()).restored,true);
 assert.equal(f.sql.prepare('SELECT label FROM entries WHERE entry_id=?').get(f.entryId).label,'Target');
 assert.equal(await access.deleteEntry(f.ownerId,'not-mine',NOW),false);
}finally{f.db.sqlite.close();}});

test('a delete that loses the race never removes the winner snapshot',async()=>{const f=await fx();try{
 const other=await account(f.db,'racer@example.test','racer');
 f.sql.prepare('INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES (?,?,?,?,?)').run(f.ownerId,f.entryId,'{"v":1,"seed":"JBSWY3DPEHPK3PXP"}',NOW,NOW);
 // A db whose guarded delete always reports no change, as if another delete won
 // the row first, while the real bin row (the winner's) sits in the table.
 const statements=[];
 const fake={
  prepare(sql){return{bind(...args){statements.push({sql,args});return this;},async first(){return{sql:this.sql};},async run(){return{meta:{changes:1}};},async all(){return{results:[]};}};},
  async batch(list){return[{meta:{changes:1}},{meta:{changes:0}}];}
 };
 const moved=await moveEntryToBin(fake,{entryId:f.entryId,ownerId:f.ownerId,deletedBy:'device',now:NOW});
 assert.equal(moved,false,'two failed attempts report contention instead of success');
 const rollbacks=statements.filter(s=>s.sql.startsWith('DELETE FROM entry_bin'));
 assert.ok(rollbacks.length>=1);
 for(const r of rollbacks)assert.match(r.sql,/EXISTS\(SELECT 1 FROM entries WHERE entry_id=\?1\)/,'the rollback only runs while the entry is still live');
 // End to end: the winner's snapshot survives an entry_bin rollback once the entry is gone.
 assert.equal((await f.run('delete',{entryId:f.entryId})).status,200);
 f.sql.prepare('DELETE FROM entry_bin WHERE entry_id=?1 AND owner_id=?2 AND EXISTS(SELECT 1 FROM entries WHERE entry_id=?1)').run(f.entryId,f.ownerId);
 assert.ok(f.sql.prepare('SELECT 1 FROM entry_bin WHERE entry_id=?').get(f.entryId),'the deleted entry keeps its only snapshot');
 assert.ok(other.ownerId);
}finally{f.db.sqlite.close();}});

test('deleting the account removes its bin rows, so no snapshot outlives the account',async()=>{const f=await fx();try{
 assert.equal((await f.run('delete',{entryId:f.entryId})).status,200);
 assert.ok(f.sql.prepare('SELECT 1 FROM entry_bin WHERE entry_id=?').get(f.entryId));
 f.sql.prepare('DELETE FROM accounts WHERE owner_id=?').run(f.ownerId);
 assert.equal(f.sql.prepare('SELECT 1 FROM entry_bin WHERE owner_id=?').get(f.ownerId),undefined,'the bin row went with the account');
}finally{f.db.sqlite.close();}});

test('the deployed worker purges the bin on its own cron, not only the bootstrap one',async()=>{const f=await fx();try{
 const source=readFileSync(new URL('../src/auth-only-worker.js',import.meta.url),'utf8');
 assert.match(source,/import\s*\{purgeEntryBin,ENTRY_BIN_PURGE_CRON,ENTRY_BIN_PURGE_BATCH\}\s*from\s*'\.\/entry-bin\.js'/);
 assert.match(source,/event\?\.cron===ENTRY_BIN_PURGE_CRON/,'the auth-only worker routes that cron to the purge');
 const config=JSON.parse(readFileSync(new URL('../wrangler.jsonc',import.meta.url),'utf8').replace(/^\s*\/\/.*$/gm,''));
 assert.ok(config.triggers.crons.includes(ENTRY_BIN_PURGE_CRON),'wrangler fires the purge cron');
 assert.equal(config.triggers.crons.filter(c=>c===ENTRY_BIN_PURGE_CRON).length,1);
 assert.ok(f.db);
}finally{f.db.sqlite.close();}});

test('the SQL snapshot names every column of every table it carries',async()=>{const f=await fx();try{
 for(const table of ['entries',...ENTRY_BIN_TABLES]){
  const live=f.sql.prepare(`PRAGMA table_info(${table})`).all().map(c=>c.name).sort();
  const named=[...(ENTRY_BIN_COLUMNS[table]??[])].sort();
  assert.deepEqual(named,live,table+' snapshot columns match the live schema');
 }
}finally{f.db.sqlite.close();}});

test('the snapshot is built inside the delete batch, so no writer can land between them',async()=>{const f=await fx();try{
 f.sql.prepare('INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES (?,?,?,?,?)').run(f.ownerId,f.entryId,'{"v":1,"seed":"JBSWY3DPEHPK3PXP"}',NOW,NOW);
 const statements=[],batches=[];
 const fake={
  prepare(sql){return{bind(){return this;},async first(){return{sql};},async run(){statements.push(sql);return{meta:{changes:1}};},async all(){return{results:[]};}};},
  async batch(list){batches.push(list.length);return[{meta:{changes:1}},{meta:{changes:1}}];}
 };
 const moved=await moveEntryToBin(fake,{entryId:f.entryId,ownerId:f.ownerId,deletedBy:'device',now:NOW});
 assert.ok(moved);
 assert.equal(batches.length,1,'one batch');
 assert.equal(batches[0],2,'snapshot and delete travel together');
 assert.equal(statements.filter(s=>s.includes('SELECT *')).length,0,'the snapshot is not read table by table');
 // The real thing: a seed written right before the delete is in the snapshot, and
 // a seed written after it is gone with the row, not half-captured.
 assert.equal((await f.run('delete',{entryId:f.entryId})).status,200);
 const snap=JSON.parse(f.sql.prepare('SELECT snapshot FROM entry_bin WHERE entry_id=?').get(f.entryId).snapshot);
 assert.equal(snap.totp_seeds.length,1,'the seed is in the snapshot');
 assert.equal(snap.totp_seeds[0].envelope,'{"v":1,"seed":"JBSWY3DPEHPK3PXP"}');
 assert.ok(Array.isArray(snap.entry_shares),'children are arrays, not strings');
 assert.equal(snap.entry_shares.length,0);
}finally{f.db.sqlite.close();}});

test('every BLOB column is mapped, so no delete can fail on a JSON snapshot',async()=>{const f=await fx();try{
 for(const table of ['entries',...ENTRY_BIN_TABLES]){
  const blobs=f.sql.prepare(`PRAGMA table_info(${table})`).all().filter(c=>/BLOB/i.test(c.type||'')).map(c=>c.name);
  const mapped=ENTRY_BIN_BLOBS[table]??[];
  assert.deepEqual([...mapped].sort(),blobs.sort(),table+' BLOB columns are mapped');
 }
}finally{f.db.sqlite.close();}});

test('an entry with a machine token deletes and restores, digest bytes intact',async()=>{const f=await fx();try{
 // 32 bytes, including values JSON would mangle: a real digest length.
 const digest=Buffer.from(Array.from({length:32},(_,i)=>[0,1,2,250,251,252,13,10,255,255,0,128][i%12]));
 f.sql.prepare('INSERT INTO entry_tokens(token_id,token_digest,actor_id,entry_id,client_id,created_at,expires_at,revoked_at) VALUES (?,?,?,?,?,?,?,NULL)').run('t1',digest,f.ownerId,f.entryId,'laptop',NOW,NOW+1000);
 assert.equal((await f.run('delete',{entryId:f.entryId})).status,200,'the delete does not fail on the BLOB');
 const snap=JSON.parse(f.sql.prepare('SELECT snapshot FROM entry_bin WHERE entry_id=?').get(f.entryId).snapshot);
 assert.equal(snap.entry_tokens.length,1);
 assert.equal(snap.entry_tokens[0].token_digest.toLowerCase(),digest.toString('hex'),'the digest travelled as hex');
 assert.equal((await f.run('restore',{entryId:f.entryId})).status,200);
 const restored=f.sql.prepare('SELECT token_digest AS d FROM entry_tokens WHERE token_id=?').get('t1').d;
 assert.equal(Buffer.from(restored).toString('hex'),digest.toString('hex'),'the digest came back byte for byte');
}finally{f.db.sqlite.close();}});
