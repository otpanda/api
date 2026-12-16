import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {PersonalOrganizationStore} from '../src/personal-organization.js';
import {WorkspaceMetadataStore,entryIncarnation} from '../src/workspace-metadata.js';
import {createPersonalOrganizationHttp} from '../src/personal-organization-http.js';

const NOW=1800000000000;
function fixture(){
 const db=database();for(const id of ['owner','other'])db.sqlite.prepare('INSERT INTO accounts VALUES (?,?)').run(id,NOW);
 db.sqlite.prepare("INSERT INTO account_security VALUES ('owner',0,0)").run();
 db.sqlite.prepare("INSERT INTO passkey_credentials VALUES ('passkey','owner',X'01',0,0,'[]','singleDevice',0,?,NULL,NULL,NULL)").run(NOW);
 db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,credential_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES ('device','owner','passkey',0,'android',?,?,?)").run(NOW,NOW,NOW+60000);
 db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('entry','owner','test','Original',?)").run(NOW);
 let now=NOW;
 return {db,clock:t=>{now=t;},legacy:new PersonalOrganizationStore(db,{clock:()=>now}),sync:new WorkspaceMetadataStore(db,{clock:()=>now})};
}
const guard={ownerId:'owner',deviceId:'device',generation:0,expiresAt:NOW+60000};
const change=(action,value,editedAt,operation='unique',extra={})=>({owner:'owner',tag:'tag',action,value,editedAt,device:'dev1',operation,...extra});
test('definition clock preserves newer online work; older deletes still win; replay cannot revive a tag',async()=>{
 const {db,clock,legacy,sync}=fixture();
 try{
  assert.equal((await legacy.replace('owner',0,{tags:[{id:'tag',label:'Server'}],entries:[{entryId:'entry',pinned:true,tagIds:['tag']}]})).ok,true);
  const losing=await sync.applyTagDefinition('owner',change('renameTag','Old offline',NOW-1));
  assert.equal(losing.winner.value,'Server');assert.equal(losing.winner.editedAt,NOW);
  const newer=change('renameTag','New offline',NOW+100,'rename');
  assert.equal((await sync.applyTagDefinition('owner',newer)).winner.editedAt,NOW+100);
  assert.deepEqual((await sync.applyTagDefinition('owner',newer)).winner,(await sync.applyTagDefinition('owner',newer)).winner);
  assert.equal((await sync.applyTagDefinition('owner',{...newer,action:'deleteTag',value:null})).error,'inconsistent_operation');
  clock(NOW+50);
  assert.equal((await legacy.replace('owner',2,{tags:[{id:'tag',label:'Earlier online'}],entries:[{entryId:'entry',pinned:true,tagIds:['tag']}]})).ok,true);
  assert.deepEqual((await legacy.read('owner')).tags,[{id:'tag',label:'New offline'}]);
  const remove=change('deleteTag',null,NOW-1000,'delete');
  const gone=await sync.applyTagDefinition('owner',remove);assert.equal(gone.winner.deleted,true);
  assert.deepEqual(await sync.applyTagDefinition('owner',remove),gone);
  assert.deepEqual(await legacy.read('owner'),{revision:4,tags:[],entries:[{entryId:'entry',pinned:true,tagIds:[]}]});
  assert.equal((await sync.applyTagDefinition('owner',change('createTag','Recreate',NOW+150,'another'))).winner.deleted,true);
  assert.deepEqual(await legacy.replace('owner',4,{tags:[{id:'tag',label:'Old client'}],entries:[]}),{ok:false});
  assert.deepEqual(await legacy.read('other'),{revision:0,tags:[],entries:[]});
 }finally{db.sqlite.close();}
});

test('queued create permits membership, legacy deletion tombstones it, and unknown delete stores nothing',async()=>{
 const {db,legacy,sync}=fixture();
 try{
  const entry={owner:'owner',entry:'entry',incarnation:await entryIncarnation('entry',NOW),field:'tag/tag',value:true,editedAt:NOW+2,device:'dev1',operation:'member'};
  assert.equal((await sync.applyEdit('owner',entry,guard)).error,'tag_missing');
  assert.equal((await sync.applyTagDefinition('owner',change('deleteTag',null,NOW-10))).error,'tag_missing');
  assert.equal(db.sqlite.prepare('SELECT count(*) AS n FROM personal_tag_tombstones').get().n,0);
  const create=change('createTag','Local made',NOW+1,'create');
  assert.deepEqual((await sync.applyTagDefinition('owner',create)).winner,{owner:'owner',tag:'tag',value:'Local made',editedAt:NOW+1,device:'dev1',operation:'create',deleted:false});
  assert.equal((await sync.applyEdit('owner',entry,guard)).winner.value,true);
  assert.deepEqual((await legacy.read('owner')).entries,[{entryId:'entry',pinned:false,tagIds:['tag']}]);
  assert.equal((await legacy.replace('owner',2,{tags:[],entries:[]})).ok,true);
  assert.equal((await sync.applyTagDefinition('owner',change('renameTag','Late rename',NOW+10,'late'))).winner.deleted,true);
  assert.equal((await sync.applyEdit('owner',entry,guard)).error,'tag_missing');
  assert.deepEqual((await legacy.read('owner')).entries,[]);
 }finally{db.sqlite.close();}
});

test('tag disappears between access checks and write: no ghost membership or success',async()=>{
 const {db,sync}=fixture();
 try{
  await sync.applyTagDefinition('owner',change('createTag','Task',NOW,'first'),guard);
  const entry={owner:'owner',entry:'entry',incarnation:await entryIncarnation('entry',NOW),field:'tag/tag',value:true,editedAt:NOW+2,device:'dev1',operation:'member'};
  let interleave=true;
  const wrapped={prepare:db.prepare,batch:async statements=>{
   if(interleave){interleave=false;await sync.applyTagDefinition('owner',change('deleteTag',null,NOW+3,'remove'),guard);}
   return db.batch(statements);
  }};
  const raced=new WorkspaceMetadataStore(wrapped,{clock:()=>NOW});
  assert.deepEqual(await raced.applyEdit('owner',entry,guard),{ok:false,status:422,error:'tag_missing'});
  assert.equal(db.sqlite.prepare("SELECT count(*) AS n FROM workspace_metadata_winners WHERE field='tag/tag'").get().n,0);
 }finally{db.sqlite.close();}
});

test('legacy PUT colliding with a newer queued definition winner rejects typed and commits nothing',async()=>{
 const {db,legacy,sync}=fixture();
 try{
  assert.equal((await legacy.replace('owner',0,{tags:[{id:'tag',label:'Server'}],entries:[]})).ok,true);
  await sync.applyTagDefinition('owner',change('renameTag','Kept offline',NOW+100,'winner'));
  const clash=await legacy.replace('owner',2,{tags:[{id:'tag',label:'Ignored'},{id:'other-tag',label:'kept OFFLINE'}],entries:[]});
  assert.deepEqual(clash,{ok:false,status:409,error:'tag_label_conflict'});
  assert.deepEqual(await legacy.read('owner'),{revision:2,tags:[{id:'tag',label:'Kept offline'}],entries:[]});
  assert.equal(db.sqlite.prepare('SELECT count(*) AS n FROM personal_tag_tombstones').get().n,0);
  const distinct=await legacy.replace('owner',2,{tags:[{id:'tag',label:'Ignored'},{id:'other-tag',label:'Distinct'}],entries:[]});
  assert.deepEqual(distinct,{ok:true,revision:3});
  assert.deepEqual((await legacy.read('owner')).tags,[{id:'tag',label:'Kept offline'},{id:'other-tag',label:'Distinct'}]);
 }finally{db.sqlite.close();}
});

test('unrelated online save does not redate unchanged preferences; delayed offline edit still wins',async()=>{
 const {db,clock,legacy,sync}=fixture();
 try{
  assert.equal((await legacy.replace('owner',0,{tags:[{id:'tag',label:'Server'}],entries:[{entryId:'entry',pinned:true,tagIds:['tag']}]})).ok,true);
  const stampOf=field=>db.sqlite.prepare("SELECT edited_at AS e FROM workspace_metadata_winners WHERE owner_id='owner' AND entry_id='entry' AND field=?").get(field).e;
  assert.equal(stampOf('pinned'),NOW);assert.equal(stampOf('tag/tag'),NOW);
  // An online whole-document save at a later time renames the tag but echoes
  // the pin and membership unchanged: neither may be restamped.
  clock(NOW+20);
  assert.equal((await legacy.replace('owner',1,{tags:[{id:'tag',label:'Renamed online'}],entries:[{entryId:'entry',pinned:true,tagIds:['tag']}]})).ok,true);
  assert.equal(stampOf('pinned'),NOW);assert.equal(stampOf('tag/tag'),NOW);
  assert.deepEqual((await legacy.read('owner')).tags,[{id:'tag',label:'Renamed online'}]);
  // The delayed offline unpin, stamped before the unrelated rename, still wins.
  const unpin={owner:'owner',entry:'entry',incarnation:await entryIncarnation('entry',NOW),field:'pinned',value:false,editedAt:NOW+10,device:'dev1',operation:'unpin'};
  const applied=await sync.applyEdit('owner',unpin,guard);
  assert.equal(applied.ok,true);assert.equal(applied.winner.value,false);
  assert.deepEqual((await legacy.read('owner')).entries,[{entryId:'entry',pinned:false,tagIds:['tag']}]);
  // A changed preference is still stamped by the save: switching the pin back on.
  clock(NOW+30);
  assert.equal((await legacy.replace('owner',3,{tags:[{id:'tag',label:'Renamed online'}],entries:[{entryId:'entry',pinned:true,tagIds:['tag']}]})).ok,true);
  assert.equal(stampOf('pinned'),NOW+30);
 }finally{db.sqlite.close();}
});

test('definition change that would oversize the legacy envelope refuses atomically; legacy HTTP accepts the last allowed state',async()=>{
 const {db,legacy,sync}=fixture();
 try{
  const http=createPersonalOrganizationHttp({db,sessions:{authenticate:async t=>t==='a'.repeat(43)?{ownerId:'owner',deviceId:'device',generation:0,expiresAt:NOW+60000,clientKind:'android'}:undefined},organization:legacy,clock:()=>NOW,native:true});
  const put=(revision,document)=>http.fetch(new Request('https://otpanda-api.abrahammurciano.workers.dev/v1/manage/organization',{method:'PUT',headers:{'content-type':'application/json',authorization:'Bearer '+'a'.repeat(43)},body:JSON.stringify({revision,document})}));
  const readDoc=async()=>{const r=await legacy.read('owner');return{revision:r.revision,document:{tags:r.tags,entries:r.entries}};};
  const env=(revision,document)=>new TextEncoder().encode(JSON.stringify({revision,document})).byteLength;
  const tagIds=[];
  for(let i=0;i<40;i++){
   const id='tag-'+String(i).padStart(2,'0')+'-'+'t'.repeat(58);
   tagIds.push(id);
   db.sqlite.prepare("INSERT INTO personal_tags(viewer_id,tag_id,label,edited_at,edit_device,edit_operation) VALUES ('owner',?,?,?,'d','o')").run(id,'L'+String(i).padStart(2,'0')+'-'.repeat(77),NOW);
  }
  const addEntry=(id,tagCount)=>{
   db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','svc','L',?)").run(id,NOW);
   const w=db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner',?,?,'true',?,'dev0',?,?)");
   w.run(id,'pinned',NOW,'op-'+id+'-p',NOW);
   for(let k=0;k<tagCount;k++)w.run(id,'tag/'+tagIds[k],NOW,'op-'+id+'-'+k,NOW);
  };
  // Legacy-valid fixture: 40 tags (<=100), well under 1,000 entries, every
  // label and tagIds list inside legacy bounds.
  let i=0,revision,document;
  while(true){({revision,document}=await readDoc());if(env(revision+1,document)>=126000)break;addEntry('fill-'+String(i++).padStart(4,'0'),40);}
  while(true){({revision,document}=await readDoc());if(env(revision+1,document)>=130980)break;addEntry('small-'+String(i++).padStart(4,'0'),1);}
  // One final entry whose ID length lands the envelope at exactly 131,027.
  ({revision,document}=await readDoc());
  const last=document.entries[document.entries.length-1];
  if(last&&last.tagIds.length===1){db.sqlite.prepare("DELETE FROM workspace_metadata_winners WHERE owner_id='owner' AND entry_id=?").run(last.entryId);db.sqlite.prepare('DELETE FROM entries WHERE entry_id=?').run(last.entryId);({revision,document}=await readDoc());}
  const probe={entryId:'tune-xxxxxxxxxx',pinned:true,tagIds:[]};
  const pad=131027-env(revision+1,document)-(JSON.stringify(probe).length+1);
  assert.ok(pad>=0&&pad<=200,'pad '+pad);
  addEntry('tune-'+'x'.repeat(10+pad),0);
  ({revision,document}=await readDoc());
  assert.equal(env(revision+1,document),131027);
  assert.ok(document.entries.length<1000&&document.tags.length===40);
  // A short create still fits the whole {revision,document} envelope.
  const created=await sync.applyTagDefinition('owner',change('createTag','x',NOW+10,'create',{tag:'created-tag'}));
  assert.equal(created.ok,true);
  ({revision,document}=await readDoc());
  assert.equal(revision,1);assert.equal(env(revision,document),131060);
  // Legacy HTTP accepts the last allowed state exactly as written.
  const accepted=await put(revision,document);
  assert.equal(accepted.status,200);
  assert.deepEqual(await accepted.json(),{ok:true,revision:2});
  // The first incompatible replay mutation (an ordinary 1->80 rename) is
  // refused typed and changes nothing.
  const refused=await sync.applyTagDefinition('owner',change('renameTag','R'.repeat(80),NOW+20,'rename',{tag:'created-tag'}));
  assert.deepEqual(refused,{ok:false,status:422,error:'organization_too_large'});
  const after=await readDoc();
  assert.deepEqual({revision:after.revision,document:after.document},{revision:2,document});
  assert.equal(db.sqlite.prepare("SELECT label FROM personal_tags WHERE viewer_id='owner' AND tag_id='created-tag'").get().label,'x');
  assert.equal(db.sqlite.prepare('SELECT count(*) AS n FROM personal_tag_tombstones').get().n,0);
  // The same mutation could never ride the legacy writer either: its
  // envelope exceeds the HTTP cap.
  const renamed={tags:after.document.tags.map(t=>t.id==='created-tag'?{id:t.id,label:'R'.repeat(80)}:t),entries:after.document.entries};
  assert.equal(env(after.revision,renamed),131139);
  assert.equal((await put(after.revision,renamed)).status,413);
  // Deletes shrink, so they stay available to recover the account.
  const removed=await sync.applyTagDefinition('owner',change('deleteTag',null,NOW+30,'remove',{tag:'created-tag'}));
  assert.equal(removed.ok,true);assert.equal(removed.winner.deleted,true);
 }finally{db.sqlite.close();}
});

test('growing field writes share the populated-entry cap; reducing edits stay free',async()=>{
 const {db,sync}=fixture();
 try{
  for(let i=0;i<1000;i++){
   const id='e'+String(i).padStart(4,'0');
   db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','svc','L',?)").run(id,NOW);
   db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner',?,'pinned','true',?,'dev0',?,?)").run(id,NOW,'op-'+id,NOW);
  }
  db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('extra','owner','svc','L',?)").run(NOW);
  const pin=(entry,editedAt,operation,value=true)=>({owner:'owner',entry,incarnation:'',field:'pinned',value,editedAt,device:'dev1',operation});
  const pinExtra=pin('extra',NOW+10,'pin-extra');pinExtra.incarnation=await entryIncarnation('extra',NOW);
  // The 1001st populated entry crosses the legacy entry cap before any byte limit.
  assert.deepEqual(await sync.applyEdit('owner',pinExtra,guard),{ok:false,status:422,error:'entry_limit'});
  assert.equal(db.sqlite.prepare("SELECT count(*) AS n FROM workspace_metadata_winners WHERE entry_id='extra'").get().n,0);
  // Reducing edits stay available; after one the same growth fits.
  const unpin=pin('e0000',NOW+20,'unpin-one',false);unpin.incarnation=await entryIncarnation('e0000',NOW);
  assert.equal((await sync.applyEdit('owner',unpin,guard)).ok,true);
  const retry=pin('extra',NOW+30,'pin-extra-2');retry.incarnation=pinExtra.incarnation;
  assert.equal((await sync.applyEdit('owner',retry,guard)).ok,true);
 }finally{db.sqlite.close();}
});

test('concurrent growth between attempts cannot push the projection past the cap',async()=>{
 const {db,sync}=fixture();
 try{
  for(let i=0;i<999;i++){
   const id='e'+String(i).padStart(4,'0');
   db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','svc','L',?)").run(id,NOW);
   db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner',?,'pinned','true',?,'dev0',?,?)").run(id,NOW,'op-'+id,NOW);
  }
  for(const id of ['ex-x','ex-y','ex-z'])db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','svc','L',?)").run(id,NOW);
  db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner','ex-x','pinned','true',?,'dev0','op-x',?)").run(NOW,NOW);
  const pinX={owner:'owner',entry:'ex-x',incarnation:await entryIncarnation('ex-x',NOW),field:'pinned',value:true,editedAt:NOW+100,device:'dev1',operation:'pin-x'};
  // Between the first attempt's snapshot and its write, another device
  // unpins ex-x and pins ex-y: the retried attempt must classify
  // growth from the fresh snapshot, not the stale recorded=true.
  let calls=0;
  const wrapped={prepare:db.prepare,batch:async statements=>{
   calls++;
   if(calls===2){
    const unpin={owner:'owner',entry:'ex-x',incarnation:pinX.incarnation,field:'pinned',value:false,editedAt:NOW+60,device:'dev2',operation:'unpin-x'};
    assert.equal((await sync.applyEdit('owner',unpin,guard)).ok,true);
    const e={owner:'owner',entry:'ex-y',incarnation:await entryIncarnation('ex-y',NOW),field:'pinned',value:true,editedAt:NOW+70,device:'dev2',operation:'pin-y'};
    assert.equal((await sync.applyEdit('owner',e,guard)).ok,true);
   }
   return db.batch(statements);
  }};
  const raced=new WorkspaceMetadataStore(wrapped,{clock:()=>NOW});
  assert.deepEqual(await raced.applyEdit('owner',pinX,guard),{ok:false,status:422,error:'entry_limit'});
  assert.equal(db.sqlite.prepare("SELECT value FROM workspace_metadata_winners WHERE owner_id='owner' AND entry_id='ex-x'").get().value,'false');
  assert.equal(db.sqlite.prepare("SELECT count(*) AS n FROM workspace_metadata_winners WHERE owner_id='owner' AND field='pinned' AND value='true'").get().n,1000);
 }finally{db.sqlite.close();}
});

test('legacy PUT whose merged output crosses the envelope refuses typed; reducing saves still land',async()=>{
 const {db,legacy,sync}=fixture();
 try{
  const tagIds=[];
  for(let i=0;i<40;i++){
   const id='tag-'+String(i).padStart(2,'0')+'-'+'t'.repeat(58);
   tagIds.push(id);
   db.sqlite.prepare("INSERT INTO personal_tags(viewer_id,tag_id,label,edited_at,edit_device,edit_operation) VALUES ('owner',?,?,?,'d','o')").run(id,'L'+String(i).padStart(2,'0')+'-'.repeat(77),NOW);
  }
  const addEntry=(id,tagCount)=>{
   db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','svc','L',?)").run(id,NOW);
   const w=db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner',?,?,'true',?,'dev0',?,?)");
   w.run(id,'pinned',NOW,'op-'+id+'-p',NOW);
   for(let k=0;k<tagCount;k++)w.run(id,'tag/'+tagIds[k],NOW,'op-'+id+'-'+k,NOW);
  };
  const env=(revision,document)=>new TextEncoder().encode(JSON.stringify({revision,document})).byteLength;
  const readDoc=async()=>{const r=await legacy.read('owner');return{revision:r.revision,document:{tags:r.tags,entries:r.entries}};};
  let i=0,revision,document;
  while(true){({revision,document}=await readDoc());if(env(revision+1,document)>=126000)break;addEntry('fill-'+String(i++).padStart(4,'0'),40);}
  while(true){({revision,document}=await readDoc());if(env(revision+1,document)>=130860)break;addEntry('small-'+String(i++).padStart(4,'0'),0);}
  ({revision,document}=await readDoc());
  const probe={entryId:'tune-xxxxxxxxxx',pinned:true,tagIds:[]};
  const pad=131000-env(revision+1,document)-(JSON.stringify(probe).length+1);
  assert.ok(pad>=0&&pad<=200,'pad '+pad);
  addEntry('tune-'+'x'.repeat(10+pad),0);
  ({revision,document}=await readDoc());
  assert.equal(env(revision+1,document),131000);
  // A newer recorded pin the online client has not seen yet.
  db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('late','owner','svc','L',?)").run(NOW);
  db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner','late','pinned','true',?,'dev9','op-late',?)").run(NOW+500,NOW);
  // The client's own document omits 'late' and adds one fresh entry: its
  // input envelope fits, but the merged output (which keeps 'late') crosses.
  const inputDoc={tags:document.tags,entries:[...document.entries,{entryId:'fresh',pinned:true,tagIds:[]}]};
  db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('fresh','owner','svc','L',?)").run(NOW);
  const inBytes=env(1,inputDoc);
  assert.ok(inBytes<=131072,'input envelope '+inBytes);
  const merged={tags:inputDoc.tags,entries:[...inputDoc.entries,{entryId:'late',pinned:true,tagIds:[]}]};
  assert.ok(env(1,merged)>131072,'merged envelope crosses');
  const refused=await legacy.replace('owner',0,inputDoc);
  assert.deepEqual(refused,{ok:false,status:422,error:'organization_too_large'});
  assert.equal(db.sqlite.prepare('SELECT count(*) AS n FROM personal_organization').get().n,0);
  // A reducing save drops the fresh addition and lands fine.
  const reduced=await legacy.replace('owner',0,document);
  assert.equal(reduced.ok,true);
  const after=await legacy.read('owner');
  assert.ok(after.entries.some(e=>e.entryId==='late'&&e.pinned));
 }finally{db.sqlite.close();}
});

test('revision digit-width boundary: unchanged rewrite cannot strand an at-cap account; reducing edits recover it',async()=>{
 const {db,legacy,sync}=fixture();
 try{
  const tagIds=[];
  for(let i=0;i<40;i++){
   const id='tag-'+String(i).padStart(2,'0')+'-'+'t'.repeat(58);
   tagIds.push(id);
   db.sqlite.prepare("INSERT INTO personal_tags(viewer_id,tag_id,label,edited_at,edit_device,edit_operation) VALUES ('owner',?,?,?,'d','o')").run(id,'L'+String(i).padStart(2,'0')+'-'.repeat(77),NOW);
  }
  const addEntry=(id,tagCount)=>{
   db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','svc','L',?)").run(id,NOW);
   const w=db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner',?,?,'true',?,'dev0',?,?)");
   w.run(id,'pinned',NOW,'op-'+id+'-p',NOW);
   for(let k=0;k<tagCount;k++)w.run(id,'tag/'+tagIds[k],NOW,'op-'+id+'-'+k,NOW);
  };
  const env=(revision,document)=>new TextEncoder().encode(JSON.stringify({revision,document})).byteLength;
  const readDoc=async()=>{const r=await legacy.read('owner');return{revision:r.revision,document:{tags:r.tags,entries:r.entries}};};
  let i=0,document,firstSmall=null;
  while(true){document=(await readDoc()).document;if(env(9,document)>=126000)break;addEntry('fill-'+String(i++).padStart(4,'0'),40);}
  while(true){document=(await readDoc()).document;if(env(9,document)>=130860)break;const id='small-'+String(i++).padStart(4,'0');firstSmall??=id;addEntry(id,0);}
  document=(await readDoc()).document;
  const probe={entryId:'tune-xxxxxxxxxx',pinned:true,tagIds:[]};
  const pad=131072-env(9,document)-(JSON.stringify(probe).length+1);
  assert.ok(pad>=0&&pad<=200,'pad '+pad);
  const tuneId='tune-'+'x'.repeat(10+pad);
  addEntry(tuneId,0);
  document=(await readDoc()).document;
  // Exactly at the cap at revision 9: one more envelope byte strands it.
  assert.equal(env(9,document),131072);
  assert.equal(env(10,document),131073);
  db.sqlite.prepare("INSERT INTO personal_organization(viewer_id,revision,updated_at) VALUES ('owner',9,?)").run(NOW);
  // An unchanged-value rewrite with a newer stamp changes no field, only the
  // revision: typed refusal, nothing committed.
  const rewrite={owner:'owner',entry:tuneId,incarnation:await entryIncarnation(tuneId,NOW),field:'pinned',value:true,editedAt:NOW+100,device:'dev1',operation:'rewrite'};
  assert.deepEqual(await sync.applyEdit('owner',rewrite,guard),{ok:false,status:422,error:'organization_too_large'});
  assert.equal(db.sqlite.prepare("SELECT revision FROM personal_organization WHERE viewer_id='owner'").get().revision,9);
  assert.equal(db.sqlite.prepare("SELECT edited_at AS e FROM workspace_metadata_winners WHERE owner_id='owner' AND entry_id=? AND field='pinned'").get(tuneId).e,NOW);
  // A reducing edit stays available across the same boundary.
  const unpin={...rewrite,value:false,editedAt:NOW+110,operation:'unpin-boundary'};
  assert.equal((await sync.applyEdit('owner',unpin,guard)).ok,true);
  assert.equal(db.sqlite.prepare("SELECT revision FROM personal_organization WHERE viewer_id='owner'").get().revision,10);
  // Restoring the exact at-cap document is refused at the wider revision:
  // the account was already one revision away from an unsaveable envelope.
  const rePin={...rewrite,editedAt:NOW+120,operation:'rewrite-2'};
  assert.deepEqual(await sync.applyEdit('owner',rePin,guard),{ok:false,status:422,error:'organization_too_large'});
  // Reducing twice makes room: the same field can be pinned again.
  const unpin2={...rewrite,entry:firstSmall,value:false,editedAt:NOW+130,operation:'unpin-boundary-2'};
  unpin2.incarnation=await entryIncarnation(firstSmall,NOW);
  assert.equal((await sync.applyEdit('owner',unpin2,guard)).ok,true);
  const rePin2={...rewrite,editedAt:NOW+140,operation:'rewrite-3'};
  assert.equal((await sync.applyEdit('owner',rePin2,guard)).ok,true);
 }finally{db.sqlite.close();}
});

test('oversized legacy account: shrinking rename stays available for recovery',async()=>{
 const {db,legacy,sync}=fixture();
 try{
  const tagIds=[];
  for(let i=0;i<40;i++){
   const id='tag-'+String(i).padStart(2,'0')+'-'+'t'.repeat(58);
   tagIds.push(id);
   db.sqlite.prepare("INSERT INTO personal_tags(viewer_id,tag_id,label,edited_at,edit_device,edit_operation) VALUES ('owner',?,?,?,'d','o')").run(id,'L'+String(i).padStart(2,'0')+'-'.repeat(77),NOW);
  }
  const addEntry=(id,tagCount)=>{
   db.sqlite.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','svc','L',?)").run(id,NOW);
   const w=db.sqlite.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) VALUES ('owner',?,?,'true',?,'dev0',?,?)");
   w.run(id,'pinned',NOW,'op-'+id+'-p',NOW);
   for(let k=0;k<tagCount;k++)w.run(id,'tag/'+tagIds[k],NOW,'op-'+id+'-'+k,NOW);
  };
  const env=(revision,document)=>new TextEncoder().encode(JSON.stringify({revision,document})).byteLength;
  const readDoc=async()=>{const r=await legacy.read('owner');return{revision:r.revision,document:{tags:r.tags,entries:r.entries}};};
  let i=0,document;
  while(true){document=(await readDoc()).document;if(env(5,document)>=131100)break;addEntry('fill-'+String(i++).padStart(4,'0'),40);}
  db.sqlite.prepare("INSERT INTO personal_organization(viewer_id,revision,updated_at) VALUES ('owner',5,?)").run(NOW);
  document=(await readDoc()).document;
  assert.ok(env(5,document)>131072,'account already oversized');
  // A rename that shrinks the projection is a reducing edit: allowed even
  // though the result is still over the cap.
  const shrink=change('renameTag','x',NOW+10,'shrink',{tag:tagIds[0]});
  assert.equal((await sync.applyTagDefinition('owner',shrink)).ok,true);
  // A rename that grows it is still refused.
  const grow=change('renameTag','G'.repeat(80),NOW+20,'grow',{tag:tagIds[1]});
  assert.deepEqual(await sync.applyTagDefinition('owner',grow),{ok:false,status:422,error:'organization_too_large'});
 }finally{db.sqlite.close();}
});
