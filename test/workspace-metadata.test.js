import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {WorkspaceMetadataStore,entryIncarnation} from '../src/workspace-metadata.js';
import {createWorkspaceMetadataHttp} from '../src/workspace-metadata-http.js';
import {PersonalOrganizationStore} from '../src/personal-organization.js';
import {createEntryManageHttp} from '../src/entry-manage-http.js';
const NOW=1800000000000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
function setup(){
 const db=database();
 for(const o of ['viewer','friend']){db.sqlite.prepare('INSERT INTO accounts VALUES (?,?)').run(o,NOW);db.sqlite.prepare('INSERT INTO account_security VALUES (?,1,0)').run(o);db.sqlite.prepare("INSERT INTO passkey_credentials VALUES ('p-'||?, ?, X'01',0,0,'[]','singleDevice',0,?,NULL,NULL,NULL)").run(o,o,NOW);db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,credential_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES ('d-'||?,?,'p-'||?,1,'web',?,?,?)").run(o,o,o,NOW,NOW,NOW+300000);}
 db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,credential_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES ('a-viewer','viewer','p-viewer',1,'android',?,?,?)").run(NOW,NOW,NOW+300000);
 db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e1','viewer','svc','Old',?)").run(NOW);
 db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('shared','friend','svc','Shared',?)").run(NOW);
 db.sqlite.prepare("INSERT INTO entry_shares(entry_id,recipient_id,created_at) VALUES ('shared','viewer',?)").run(NOW);
 const sessions={authenticate:async token=>token==='w'.repeat(43)?{ownerId:'viewer',deviceId:'d-viewer',generation:1,expiresAt:NOW+300000,clientKind:'web'}:token==='n'.repeat(43)?{ownerId:'viewer',deviceId:'a-viewer',generation:1,expiresAt:NOW+300000,clientKind:'android'}:undefined};
 const store=new WorkspaceMetadataStore(db,{clock:()=>NOW}),organization=new PersonalOrganizationStore(db,{clock:()=>NOW});
 const http=createWorkspaceMetadataHttp({db,sessions,store,clock:()=>NOW,native:true});
 const manage=createEntryManageHttp({db,sessions:{authenticate:async()=>({ownerId:'viewer',deviceId:'d-viewer',generation:1,expiresAt:NOW+300000,clientKind:'web'})},clock:()=>NOW});
 return{db,store,organization,http,manage};
}
const inc=(entry,created=NOW)=>entryIncarnation(entry,created);
const edit=async(entry,field,value,editedAt,device='dev1',operation='op1',owner='viewer')=>({owner,entry,incarnation:await inc(entry),field,value,editedAt,device,operation});
const editShared=async(field,value,editedAt,device='dev1',operation='op1',generation=0)=>({owner:'viewer',entry:'shared',incarnation:await entryIncarnation('shared',NOW,{viewerId:'viewer',generation}),field,value,editedAt,device,operation});
function request(path='/v1/manage/workspace/metadata',method='POST',body,headers={}){return new Request(API+path,{method,headers:{origin:APP,authorization:'Bearer '+'w'.repeat(43),'content-type':'application/json',...headers},...(body===undefined?{}:{body:JSON.stringify(body)})});}
const label=(db,entry='e1')=>db.sqlite.prepare('SELECT label FROM entries WHERE entry_id=?').get(entry).label;
const orgEntries=async(organization,viewer='viewer')=>(await organization.read(viewer)).entries;
const winners=(db,field='label',entry='e1')=>db.sqlite.prepare('SELECT * FROM workspace_metadata_winners WHERE entry_id=? AND field=?').get(entry,field);

test('winning label edit applies with original stamp and feeds bootstrap',async()=>{
 const {db,store,http}=setup();
 const e=await edit('e1','label','New',1000);
 const r=await http.fetch(request(undefined,'POST',{edits:[e]}));
 assert.equal(r.status,200);
 const body=await r.json();
 assert.equal(body.winners.length,1);
 assert.deepEqual({...body.winners[0],incarnation:undefined},{owner:'viewer',entry:'e1',field:'label',value:'New',editedAt:1000,device:'dev1',operation:'op1',incarnation:undefined});
 assert.equal(label(db),'New');
 const boot=await(await http.fetch(request('/v1/manage/workspace/bootstrap','GET'))).json();
 const entry=boot.entries.find(x=>x.entry==='e1');
 assert.equal(entry.winners.length,1);
 assert.equal(entry.winners[0].editedAt,1000);
 assert.equal(boot.revision,await(await http.fetch(request('/v1/manage/workspace/bootstrap','GET'))).json().then(b=>b.revision));
 db.sqlite.close();
});

test('delayed older edit loses and gets the actual newer winner, never an error',async()=>{
 const {db,http}=setup();
 await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','Newer',2000,'dev1','opA')]}));
 const r=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','Older',1000,'dev1','opB')]}));
 assert.equal(r.status,200);
 const body=await r.json();
 assert.equal(body.winners[0].value,'Newer');
 assert.equal(body.winners[0].editedAt,2000);
 assert.equal(label(db),'Newer');
 db.sqlite.close();
});

test('same stamp with a different value is an inconsistent replay',async()=>{
 const {db,http}=setup();
 await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','First',1000)]}));
 const same=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','First',1000)]}));
 assert.equal(same.status,200);
 const conflict=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','Different',1000)]}));
 assert.equal(conflict.status,409);
 assert.deepEqual(await conflict.json(),{error:'inconsistent_operation'});
 db.sqlite.close();
});

test('legacy online rename records the server stamp and beats a delayed offline edit',async()=>{
 const {db,http,manage}=setup();
 const rename=await manage.fetch(new Request(API+'/v1/manage/entry/rename',{method:'POST',headers:{origin:APP,authorization:'Bearer '+'w'.repeat(43),'content-type':'application/json'},body:JSON.stringify({entryId:'e1',label:'Online'})}));
 assert.equal(rename.status,200);
 const w=winners(db);
 assert.equal(w.device,'server');
 assert.equal(w.edited_at,NOW);
 const r=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','Stale',NOW-1000)]}));
 assert.equal(r.status,200);
 assert.equal((await r.json()).winners[0].value,'Online');
 assert.equal(label(db),'Online');
 db.sqlite.close();
});

test('a skewed but accepted future stamp wins, and a later online rename does not overwrite it',async()=>{
 const {db,http,manage}=setup();
 const r=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','Future',NOW+3600000)]}));
 assert.equal(r.status,200);
 const rename=await manage.fetch(new Request(API+'/v1/manage/entry/rename',{method:'POST',headers:{origin:APP,authorization:'Bearer '+'w'.repeat(43),'content-type':'application/json'},body:JSON.stringify({entryId:'e1',label:'Online'})}));
 assert.equal(rename.status,200);
 assert.equal(label(db),'Future'); // canonical column aligned back to the winner
 assert.equal(winners(db).edited_at,NOW+3600000); // never restamped
 db.sqlite.close();
});

test('stamps beyond the skew limit fail typed clock_skew with serverTime, never clamped or restamped',async()=>{
 const {db,http}=setup();
 const e=await edit('e1','label','Far',NOW+90000000);
 const r=await http.fetch(request(undefined,'POST',{edits:[e]}));
 assert.equal(r.status,400);
 assert.deepEqual(await r.json(),{error:'clock_skew',serverTime:NOW});
 assert.equal(label(db),'Old');
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM workspace_metadata_winners').get().n,0);
 // After the wall clock catches up, the SAME original stamp is accepted
 // (rearmed, never restamped).
 const later=NOW+90000001;
 db.sqlite.prepare('UPDATE device_sessions SET expires_at=?').run(later+300000);
 const {WorkspaceMetadataStore}=await import('../src/workspace-metadata.js');
 const store2=new WorkspaceMetadataStore(db,{clock:()=>later});
 const guard={ownerId:'viewer',deviceId:'d-viewer',generation:1,expiresAt:later+300000};
 const r2=await store2.applyEdit('viewer',e,guard);
 assert.equal(r2.ok,true);
 assert.equal(r2.winner.editedAt,NOW+90000000);
 assert.equal(label(db),'Far');
 db.sqlite.close();
});

test('bootstrap carries serverTime for bounded client clock calibration',async()=>{
 const {db,http}=setup();
 const boot=await(await http.fetch(request('/v1/manage/workspace/bootstrap','GET'))).json();
 assert.equal(boot.serverTime,NOW);
 assert.equal(typeof boot.revision,'string');
 db.sqlite.close();
});

test('field authority: recipient cannot rename a shared entry but can pin it',async()=>{
 const {db,http,organization}=setup();
 const denied=await http.fetch(request(undefined,'POST',{edits:[await editShared('label','Takeover',1000)]}));
 assert.equal(denied.status,403);
 assert.deepEqual(await denied.json(),{error:'scope_revoked'});
 const pinned=await http.fetch(request(undefined,'POST',{edits:[await editShared('pinned',true,1000)]}));
 assert.equal(pinned.status,200);
 assert.deepEqual(await orgEntries(organization),[{entryId:'shared',pinned:true,tagIds:[]}]);
 db.sqlite.close();
});

test('owner field must match the session identity',async()=>{
 const {db,http}=setup();
 const e=await edit('e1','label','X',1000);e.owner='friend';
 const r=await http.fetch(request(undefined,'POST',{edits:[e]}));
 assert.equal(r.status,400);
 assert.deepEqual(await r.json(),{error:'invalid_edit'});
 db.sqlite.close();
});

test('unknown or reincarnated entry and bad incarnation are incarnation_changed',async()=>{
 const {db,http}=setup();
 const missing=await http.fetch(request(undefined,'POST',{edits:[await edit('nope','label','X',1000)]}));
 assert.equal(missing.status,404);
 assert.deepEqual(await missing.json(),{error:'incarnation_changed'});
 const e=await edit('e1','label','X',1000);e.incarnation='stale';
 const stale=await http.fetch(request(undefined,'POST',{edits:[e]}));
 assert.equal(stale.status,404);
 db.sqlite.close();
});

test('tag membership requires an existing definition (422 tag_missing), then applies',async()=>{
 const {db,http,organization}=setup();
 const missing=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','tag/t1',true,1000)]}));
 assert.equal(missing.status,422);
 assert.deepEqual(await missing.json(),{error:'tag_missing'});
 await organization.replace('viewer',0,{tags:[{id:'t1',label:'Work'}],entries:[]});
 const ok=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','tag/t1',true,1000)]}));
 assert.equal(ok.status,200);
 assert.deepEqual(await orgEntries(organization),[{entryId:'e1',pinned:false,tagIds:['t1']}]);
 db.sqlite.close();
});

test('whole-document PUT records server stamps and never overwrites a newer winner',async()=>{
 const {db,http,organization}=setup();
 await organization.replace('viewer',0,{tags:[{id:'t1',label:'Work'}],entries:[]});
 await http.fetch(request(undefined,'POST',{edits:[await edit('e1','pinned',true,NOW+3600000)]}));
 const put=await organization.replace('viewer',2,{tags:[{id:'t1',label:'Work'}],entries:[{entryId:'e1',pinned:false,tagIds:[]}]});
 assert.equal(put.ok,true);
 assert.deepEqual(await orgEntries(organization),[{entryId:'e1',pinned:true,tagIds:[]}]); // overlay kept the newer winner
 const w=winners(db,'pinned');
 assert.equal(w.edited_at,NOW+3600000);
 const put2=await organization.replace('viewer',3,{tags:[{id:'t1',label:'Work'}],entries:[{entryId:'e1',pinned:false,tagIds:['t1']}]});
 assert.equal(put2.ok,true);
 assert.equal(winners(db,'tag/t1').device,'server'); // PUT-written field recorded with server stamp
 assert.equal(winners(db,'tag/t1').edited_at,NOW);
 db.sqlite.close();
});

test('bootstrap revision is content-derived: changes with winners and tags, stable otherwise',async()=>{
 const {db,http,organization}=setup();
 const get=async()=>(await(await http.fetch(request('/v1/manage/workspace/bootstrap','GET'))).json());
 const a=await get();
 assert.deepEqual(await get(),a);
 await http.fetch(request(undefined,'POST',{edits:[await edit('e1','pinned',true,1000)]}));
 const b=await get();
 assert.notEqual(b.revision,a.revision);
 await organization.replace('viewer',1,{tags:[{id:'t1',label:'Work'}],entries:[]});
 const c=await get();
 assert.notEqual(c.revision,b.revision);
 assert.deepEqual(c.tags,[{id:'t1',label:'Work'}]);
 db.sqlite.close();
});

test('transport boundaries: session, origin, method, body shape and native bearer',async()=>{
 const {db,http}=setup();
 assert.equal((await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','X',1)]},{origin:'https://evil.test'}))).status,403);
 const unauth=await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','X',1)]},{authorization:'Bearer nope'}));
 assert.equal(unauth.status,401);
 assert.deepEqual(await unauth.json(),{error:'session_required'});
 assert.equal((await http.fetch(request(undefined,'GET'))).status,405);
 assert.equal((await http.fetch(request(undefined,'POST',{edits:[]}))).status,400);
 assert.equal((await http.fetch(request(undefined,'POST',{edits:[await edit('e1','label','X',1)],extra:1}))).status,400);
 const native=await http.fetch(new Request(API+'/v1/manage/workspace/metadata',{method:'POST',headers:{authorization:'Bearer '+'n'.repeat(43),'content-type':'application/json'},body:JSON.stringify({edits:[await edit('e1','label','Native',1000)]})}));
 assert.equal(native.status,200);
 assert.equal(native.headers.get('access-control-allow-origin'),null);
 db.sqlite.close();
});

test('an adjacent stale organization PUT writes neither document nor winners',async()=>{
 const {db,organization}=setup();
 const first=await organization.replace('viewer',0,{tags:[{id:'t1',label:'Work'}],entries:[{entryId:'e1',pinned:false,tagIds:[]}]});
 assert.equal(first.ok,true);
 // An unchanged preference is not restamped and records no winner row at all.
 const rowCount=()=>db.sqlite.prepare(`SELECT count(*) AS n FROM workspace_metadata_winners WHERE owner_id='viewer' AND entry_id='e1' AND field='pinned'`).get().n;
 assert.equal(rowCount(),0);
 // Adjacent stale CAS: expected revision exactly one behind the committed one.
 // The rejected CAS must commit neither the document nor any winner value,
 // and no reader can observe a poisoned winner at any point (single batch).
 const stale=await organization.replace('viewer',0,{tags:[{id:'t1',label:'Work'}],entries:[{entryId:'e1',pinned:true,tagIds:[]}]});
 assert.equal(stale.ok,false);
 assert.equal(rowCount(),0);
 assert.equal((await organization.read('viewer')).entries.find(e=>e.entryId==='e1')?.pinned??false,false);
 assert.equal(db.sqlite.prepare('SELECT revision FROM personal_organization').get().revision,1);
 db.sqlite.close();
});

test('a winner never commits without live session and access (no poison)',async()=>{
 const {db,store}=setup();
 const dead={ownerId:'viewer',deviceId:'dead',generation:1,expiresAt:NOW+300000};
 const r=await store.applyEdit('viewer',await edit('e1','label','Poison',1000),dead);
 assert.equal(r.ok,false);
 assert.equal(label(db),'Old');
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM workspace_metadata_winners').get().n,0);
 const p=await store.applyEdit('viewer',await edit('e1','pinned',true,1000),dead);
 assert.equal(p.ok,false);
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM workspace_metadata_winners').get().n,0);
 db.sqlite.close();
});

test('remove and re-accept advances the durable access generation, voiding stale incarnations',async()=>{
 const {db,http,store,manage}=setup();
 const guard={ownerId:'viewer',deviceId:'d-viewer',generation:1,expiresAt:NOW+300000};
 // Generation 0 edit wins.
 const r1=await http.fetch(request(undefined,'POST',{edits:[await editShared('pinned',true,1000)]}));
 assert.equal(r1.status,200);
 // Removal clears viewer-private winners and advances the generation to 1.
 const rm=await manage.fetch(new Request(API+'/v1/manage/entry/remove',{method:'POST',headers:{origin:APP,authorization:'Bearer '+'w'.repeat(43),'content-type':'application/json'},body:JSON.stringify({entryId:'shared'})}));
 assert.equal(rm.status,200);
 assert.equal(db.sqlite.prepare(`SELECT count(*) n FROM workspace_metadata_winners WHERE entry_id='shared'`).get().n,0);
 assert.equal(db.sqlite.prepare(`SELECT generation FROM recipient_access_generations WHERE recipient_id='viewer' AND entry_id='shared'`).get().generation,1);
 // Owner re-share advances the generation to 2 (same-millisecond safe).
 const {EntryAccess}=await import('../src/entry-access.js');
 const access=new EntryAccess(db,null);
 assert.equal(await access.share('friend','shared','viewer',{},NOW),true);
 assert.equal(db.sqlite.prepare(`SELECT generation FROM recipient_access_generations WHERE recipient_id='viewer' AND entry_id='shared'`).get().generation,2);
 // Re-accept clears the exclusion (invite path); a stale generation-0 edit is void.
 db.sqlite.prepare(`DELETE FROM recipient_entry_exclusions WHERE recipient_id='viewer' AND entry_id='shared'`).run();
 const stale=await editShared('pinned',false,500,'dev1','opOld',0);
 assert.equal((await store.applyEdit('viewer',stale,guard)).status,404);
 // The current generation applies.
 const fresh=await editShared('pinned',false,2000,'dev1','opNew',2);
 const r2=await store.applyEdit('viewer',fresh,guard);
 assert.equal(r2.ok,true);
 assert.equal(r2.winner.value,false);
 db.sqlite.close();
});

test('bootstrap normalizes owner-shared winners to the viewer and marks role',async()=>{
 const {db,http}=setup();
 db.sqlite.prepare(`INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('friend','shared','label','"Shared"',1000,'devF','opF',1000)`).run();
 const boot=await(await http.fetch(request('/v1/manage/workspace/bootstrap','GET'))).json();
 const shared=boot.entries.find(x=>x.entry==='shared');
 assert.equal(shared.role,'reader');
 assert.equal(shared.winners.length,1);
 assert.equal(shared.winners[0].owner,'viewer');
 const own=boot.entries.find(x=>x.entry==='e1');
 assert.equal(own.role,'owner');
 db.sqlite.close();
});

// app#725: a client that checks on resume and reconnect sends the revision it
// holds. The revision is a digest of exactly the list that would be sent, so an
// equal one is answered with a few bytes instead of the whole list, and every
// change that alters the list changes it.
test('bootstrap with the held revision answers unchanged, and any list change moves it',async()=>{
 const {db,http,store}=setup();
 const first=await store.bootstrap('viewer');
 assert.equal(typeof first.revision,'string');
 assert.equal(first.revision.length,43);
 const same=await store.bootstrap('viewer',{since:first.revision});
 assert.deepEqual(same,{unchanged:true,revision:first.revision,serverTime:NOW});
 assert.equal(same.entries,undefined);

 // A label edit, a tag, a new entry and a share each move the digest.
 const guard={ownerId:'viewer',deviceId:'dev1',generation:1};
 db.sqlite.prepare(`UPDATE entries SET label='Renamed' WHERE entry_id='e1'`).run();
 const afterRename=await store.bootstrap('viewer',{since:first.revision});
 assert.equal(afterRename.unchanged,undefined);
 assert.notEqual(afterRename.revision,first.revision);
 db.sqlite.prepare("INSERT INTO personal_tags(viewer_id,tag_id,label,edited_at,edit_device,edit_operation) VALUES ('viewer','t1','Work',?,'dev1','op1')").run(NOW);
 const afterTag=await store.bootstrap('viewer',{since:afterRename.revision});
 assert.equal(afterTag.unchanged,undefined);
 db.sqlite.prepare(`INSERT INTO entries(entry_id,owner_id,service_id,label,created_at,mutation_revision) VALUES ('e9','viewer','svc','New',?,1)`).run(NOW);
 const afterAdd=await store.bootstrap('viewer',{since:afterTag.revision});
 assert.equal(afterAdd.unchanged,undefined);
 assert.ok(afterAdd.entries.some(e=>e.entry==='e9'));
 // The list is back to what the client holds: an unchanged answer, not a new one.
 const settled=afterAdd.revision;
 assert.deepEqual(await store.bootstrap('viewer',{since:settled}),{unchanged:true,revision:settled,serverTime:NOW});

 // A malformed revision is a client bug, not a 500.
 await assert.rejects(()=>store.bootstrap('viewer',{since:'nope'}));

 // Over HTTP the parameter is the only one allowed, and only on the GET.
 const ok=await http.fetch(request('/v1/manage/workspace/bootstrap?revision='+encodeURIComponent(settled),'GET'));
 assert.equal(ok.status,200);
 assert.equal((await ok.json()).unchanged,true);
 for(const bad of ['?revision=nope','?revision='+settled+'&x=1','?x=1']){
  assert.equal((await http.fetch(request('/v1/manage/workspace/bootstrap'+bad,'GET'))).status,400,bad);
 }
 assert.equal((await http.fetch(request('/v1/manage/workspace/metadata?revision='+settled,'POST',{}))).status,400);
 db.sqlite.close();
});

test('bootstrap bounded contract: complete marker, advertised limits, typed byte/entry overflow',async()=>{
 const {db,store}=setup();
 // Default 200 carries the completeness marker and the advertised bounds.
 const boot=await store.bootstrap('viewer');
 assert.equal(boot.complete,true);
 assert.deepEqual(boot.limits,{entries:5000,winners:100000,bytes:4194304});
 // Injected byte cap: serialized body over the bound refuses typed, never truncated.
 const tiny=new WorkspaceMetadataStore(db,{clock:()=>NOW,limits:{bytes:64}});
 assert.deepEqual(await tiny.bootstrap('viewer'),{ok:false,status:413,error:'workspace_snapshot_too_large',bound:'bytes',limit:64});
 // Injected entry cap: more visible rows than the cap refuse typed.
 const oneOver=new WorkspaceMetadataStore(db,{clock:()=>NOW,limits:{entries:1}});
 assert.deepEqual(await oneOver.bootstrap('viewer'),{ok:false,status:413,error:'workspace_snapshot_too_large',bound:'entries',limit:1});
 db.sqlite.close();
});

test('bootstrap carries the canonical display baseline in one atomic batch snapshot',async()=>{
 const {db,http,store}=setup();
 db.sqlite.prepare(`UPDATE entries SET account_name='alice@example.com' WHERE entry_id='shared'`).run();
 db.sqlite.prepare(`INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('friend','shared','label','"Shared"',1000,'devF','opF',1000)`).run();
 const batches=[],direct=[],batched=new Set();
 const spy={...db,batch:async s=>{batches.push(s);for(const x of s)batched.add(x);return db.batch(s);},prepare:sql=>{const q=db.prepare(sql);return{__sql:sql,bind:(...v)=>{const b=q.bind(...v);const exec={__sql:sql,first:async()=>{if(!batched.has(exec))direct.push(sql);return b.first();},all:async()=>{if(!batched.has(exec))direct.push(sql);return b.all();},run:async()=>{if(!batched.has(exec))direct.push(sql);return b.run();}};return exec;}};}};
 const storeSpy=new WorkspaceMetadataStore(spy,{clock:()=>NOW});
 const boot=await storeSpy.bootstrap('viewer');
 // Exactly one batch of 4 statements (entries, winners, revision, tags); no sequential awaited selects.
 assert.equal(batches.length,1);
 assert.equal(batches[0].length,4);
 assert.equal(direct.length,0);
 const own=boot.entries.find(x=>x.entry==='e1');
 assert.equal(own.label,'Old');
 assert.equal(own.account,''); // NULL canonical account is '' on the wire
 // Full ManagedEntry descriptor from the same snapshot.
 assert.deepEqual({serviceId:own.serviceId,serviceName:own.serviceName,iconKey:own.iconKey,catalogId:own.catalogId,issuer:own.issuer,createdAt:own.createdAt,totp:own.totp,digits:own.digits},{serviceId:'svc',serviceName:null,iconKey:null,catalogId:null,issuer:null,createdAt:NOW,totp:false,digits:null});
 const shared=boot.entries.find(x=>x.entry==='shared');
 assert.equal(shared.role,'reader');
 assert.equal(shared.label,'Shared');
 assert.equal(shared.account,'alice@example.com');
 assert.equal(shared.winners[0].value,'Shared'); // baseline equals the applied winner value
 // Seed presence flows into the descriptor (owner's seed, custom-totp names its own label).
 db.sqlite.prepare("INSERT INTO services(service_id,name,icon_key) VALUES ('svc','Example Service','icon-x')").run();
 db.sqlite.prepare("INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at,digits) VALUES ('viewer','e1','{}',?, ?, 6)").run(NOW,NOW).catch?.(()=>{});
 db.sqlite.prepare("INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at,algorithm,digits,period,seed_bytes) VALUES ('viewer','e1','{}',?,?,NULL,6,NULL,NULL) ON CONFLICT(entry_id) DO NOTHING").run(NOW,NOW);
 const boot2=await storeSpy.bootstrap('viewer');
 const own2=boot2.entries.find(x=>x.entry==='e1');
 assert.equal(own2.serviceName,'Example Service');
 assert.equal(own2.iconKey,'icon-x');
 assert.equal(own2.totp,true);
 assert.equal(own2.digits,6);
 assert.notEqual(boot2.revision,boot.revision); // descriptor is part of the revision basis
 db.sqlite.close();
});

test('legacy PATCH and account writers record server stamps and stay ordered in one millisecond',async()=>{
 const {db}=setup();
 const {EntryAccess}=await import('../src/entry-access.js');
 const {ServiceMetadata}=await import('../src/service-metadata.js');
 const access=new EntryAccess(db,null),metadata=new ServiceMetadata(db);
 assert.equal(await access.updateEntry('viewer','e1','First',NOW),true);
 assert.equal(await access.updateEntry('viewer','e1','Second',NOW),true);
 assert.equal(label(db),'Second');
 const w=winners(db,'label');
 assert.equal(w.device,'server');
 assert.equal(w.edited_at,NOW+1);
 assert.equal(await metadata.setEntryAccount('viewer','e1','a@x.test',NOW),true);
 assert.equal(db.sqlite.prepare('SELECT account_name FROM entries WHERE entry_id=?').get('e1').account_name,'a@x.test');
 assert.equal(winners(db,'account').edited_at,NOW);
 db.sqlite.close();
});

test('entry creation records initial label and account winners with the server stamp',async()=>{
 const {db}=setup();
 const {SourceEntryStore}=await import('../src/source-entries.js');
 const sources=new SourceEntryStore(db,null);
 const id=await sources.createEntry('viewer','svc','Created',NOW,{accountName:'c@x.test'});
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM workspace_metadata_winners WHERE entry_id=?').get(id).n,2);
 assert.equal(db.sqlite.prepare(`SELECT device FROM workspace_metadata_winners WHERE entry_id=? AND field='label'`).get(id).device,'server');
 db.sqlite.close();
});

test('metadata wire: account is a STRING, empty maps to canonical NULL and back',async()=>{
 const {db,store,http}=setup();
 // Empty string is the canonical no-account value: stored as NULL, returned as ''.
 const e=await edit('e1','account','',1000);
 const r=await http.fetch(request(undefined,'POST',{edits:[e]}));
 assert.equal(r.status,200);
 const body=await r.json();
 assert.equal(body.winners[0].value,'');
 assert.equal(db.sqlite.prepare('SELECT account_name FROM entries WHERE entry_id=?').get('e1').account_name,null);
 assert.equal(JSON.parse(winners(db,'account').value),null);
 const boot=await(await http.fetch(request('/v1/manage/workspace/bootstrap','GET'))).json();
 assert.equal(boot.entries.find(x=>x.entry==='e1').winners.find(w=>w.field==='account').value,'');
 // Legacy null is accepted and also reads back as ''.
 const e2=await edit('e1','account',null,2000,'dev1','op2');
 const r2=await http.fetch(request(undefined,'POST',{edits:[e2]}));
 assert.equal(r2.status,200);
 assert.equal((await r2.json()).winners[0].value,'');
 assert.equal(db.sqlite.prepare('SELECT account_name FROM entries WHERE entry_id=?').get('e1').account_name,null);
 db.sqlite.close();
});

test('metadata wire: noncanonical text and oversized stamp ids are rejected, never normalized',async()=>{
 const {db,http}=setup();
 const bad=[
  await edit('e1','label',' padded',1000),
  await edit('e1','label','padded ',1000),
  await edit('e1','label','bad\tlabel',1000),
  await edit('e1','label','',1000),
  await edit('e1','label','x'.repeat(121),1000),
  await edit('e1','account',' padded',1000),
  await edit('e1','account','x'.repeat(121),1000),
  await edit('e1','label','Ok',1000,'d'.repeat(65),'op1'),
  await edit('e1','label','Ok',1000,'dev1','o'.repeat(65)),
 ];
 for(const b of bad){
  const r=await http.fetch(request(undefined,'POST',{edits:[b]}));
  assert.equal(r.status,400,JSON.stringify(b));
  assert.equal((await r.json()).error,'invalid_edit');
 }
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM workspace_metadata_winners').get().n,0);
 assert.equal(label(db),'Old');
 db.sqlite.close();
});

test('legacy writers store and stamp canonical text',async()=>{
 const {db,http,manage}=setup();
 // Legacy rename trims, then stamps exactly the stored value.
 const r=await manage.fetch(new Request(API+'/v1/manage/entry/rename',{method:'POST',headers:{origin:APP,authorization:'Bearer '+'w'.repeat(43),'content-type':'application/json'},body:JSON.stringify({entryId:'e1',label:'  Trimmed  '})}));
 assert.equal(r.status,200);
 assert.equal(label(db),'Trimmed');
 assert.equal(JSON.parse(winners(db,'label').value),'Trimmed');
 // Control characters are rejected.
 const r2=await manage.fetch(new Request(API+'/v1/manage/entry/rename',{method:'POST',headers:{origin:APP,authorization:'Bearer '+'w'.repeat(43),'content-type':'application/json'},body:JSON.stringify({entryId:'e1',label:'bad\tlabel'})}));
 assert.equal(r2.status,400);
 // Creation requires canonical input; account '' is the canonical no-account value.
 const {SourceEntryStore}=await import('../src/source-entries.js');
 const sources=new SourceEntryStore(db,null);
 await assert.rejects(()=>sources.createEntry('viewer','svc',' padded',NOW),TypeError);
 const id=await sources.createEntry('viewer','svc','Created2',NOW,{accountName:''});
 assert.equal(db.sqlite.prepare('SELECT account_name FROM entries WHERE entry_id=?').get(id).account_name,null);
 assert.equal(db.sqlite.prepare(`SELECT count(*) n FROM workspace_metadata_winners WHERE entry_id=? AND field='account'`).get(id).n,0);
 db.sqlite.close();
});

test('an exclusion landing between the incarnation read and the batch voids the edit in-batch',async()=>{
 const {db,store}=setup();
 const guard={ownerId:'viewer',deviceId:'d-viewer',generation:1,expiresAt:NOW+300000};
 const batch=db.batch.bind(db);
 let first=true;
 db.batch=async(stmts)=>{if(first){first=false;db.sqlite.prepare(`INSERT INTO recipient_entry_exclusions(recipient_id,entry_id,created_at) VALUES('viewer','shared',?)`).run(NOW);}return batch(stmts);};
 const r=await store.applyEdit('viewer',await editShared('pinned',true,1000),guard);
 assert.equal(r.ok,false);
 assert.equal(r.status,404);
 assert.equal(db.sqlite.prepare(`SELECT count(*) n FROM workspace_metadata_winners`).get().n,0);
 db.sqlite.close();
});

test('a re-accept landing between the incarnation read and the batch voids the stale-generation edit in-batch',async()=>{
 const {db,store}=setup();
 const guard={ownerId:'viewer',deviceId:'d-viewer',generation:1,expiresAt:NOW+300000};
 const batch=db.batch.bind(db);
 let first=true;
 db.batch=async(stmts)=>{if(first){first=false;db.sqlite.prepare(`INSERT INTO recipient_access_generations(recipient_id,entry_id,generation) VALUES('viewer','shared',1)`).run();}return batch(stmts);};
 const r=await store.applyEdit('viewer',await editShared('pinned',true,1000),guard);
 assert.equal(r.ok,false);
 assert.equal(r.status,404);
 assert.equal(db.sqlite.prepare(`SELECT count(*) n FROM workspace_metadata_winners`).get().n,0);
 assert.equal(db.sqlite.prepare('SELECT count(*) n FROM personal_organization WHERE revision>0').get().n,0);
 db.sqlite.close();
});
