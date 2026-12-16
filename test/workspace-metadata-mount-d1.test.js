import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {getPlatformProxy} from 'wrangler';
import {createAuthOnlyWorker} from '../src/auth-only-worker.js';
import {AccountIdentityService} from '../src/account-identity.js';
import {PasskeySignupService} from '../src/passkey-signup.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {authenticator} from './passkey-fixture.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
// Mounted-workspace-metadata qualification against a REAL workerd D1 binding
// (wrangler getPlatformProxy, local), through the current auth-only-worker
// composition: route allowlist, CORS, web+android sessions, revocation
// interleavings, reader normalization, stale generation, typed clock_skew and
// bounded payload. CPU time is NOT proven locally and remains a pre-release gate.
async function d1(){
 const proxy=await getPlatformProxy({configPath:new URL('./wrangler-test.json',import.meta.url).pathname,persist:{path:'/tmp/d1proxy/.state-'+process.pid+'-'+Date.now()}});
 const db=proxy.env.DB;
 for(const file of readdirSync(new URL('../migrations/',import.meta.url)).sort()){
  // Local workerd D1 exec runs one statement per line; the sqlite helper
  // applies whole files. Normalize to single-line statements (trigger bodies
  // kept whole, PRAGMA lines dropped: D1 enforces foreign keys).
  const lines=readFileSync(new URL('../migrations/'+file,import.meta.url),'utf8').split('\n').map(l=>l.replace(/\s--.*$/,'')).filter(l=>!/\bPRAGMA\b/i.test(l)&&l.trim()&&!l.trim().startsWith('--'));
  const statements=[];let current='',triggerMode=false;
  for(const line of lines){
   const trimmed=line.trim();
   if(!current&&/CREATE\s+TRIGGER/i.test(trimmed))triggerMode=true;
   current+=(current?' ':'')+trimmed;
   if(triggerMode){if(/^END\s*;\s*$/.test(trimmed)){statements.push(current);current='';triggerMode=false;}}
   else if(/;\s*$/.test(trimmed)){statements.push(current);current='';}
  }
  if(current.trim())statements.push(current);
  for(const statement of statements)await db.exec(statement);
 }
 return {proxy,db};
}
const limiter=()=>({limit:async()=>({success:true})});
function env(db){
 const e={DEPLOYMENT_STAGE:'auth-only',AUTH_ONLY_SIGNUP_EMAIL:'owner@example.test',DB:db,BREVO_API_KEY:'synthetic',BREVO_SENDER_EMAIL:'project@example.test',BREVO_REPLY_TO_EMAIL:'project@example.test',NATIVE_AUTH_ENABLED:'1'};
 for(const k of ['SIGNUP_ADDRESS_LIMIT','SIGNUP_GLOBAL_LIMIT','SIGNUP_VERIFY_ADDRESS_LIMIT','SIGNUP_VERIFY_GLOBAL_LIMIT','IDENTITY_ADDRESS_LIMIT','IDENTITY_AUTH_GLOBAL_LIMIT','IDENTITY_READ_GLOBAL_LIMIT'])e[k]=limiter();
 return e;
}
async function account(db,email='a@example.com',clientKind='web'){
 const identity=new AccountIdentityService(db),signup=new PasskeySignupService(db),a=authenticator();
 const e=await identity.issueEmailChallenge({purpose:'signup-email',email}),c=await signup.begin({email,emailToken:e.token,binding:'rt-'+email});
 const proof=await signup.finish({token:c.token,binding:'rt-'+email,response:a.registration({expected:c.options.challenge})});
 const issued=await new DeviceSessionService(db).issue({proof:{...proof,purpose:'authenticate',verifiedAt:Date.now()},clientKind});
 return {ownerId:proof.ownerId,access:issued.access,deviceId:issued.deviceId,authenticator:a};
}
const req=(path,{method='GET',headers={},body,origin=APP}={})=>{
 const h={'CF-Connecting-IP':'192.0.2.1',...headers};
 if(origin!==null)h.Origin=origin;
 const r=new Request(API+path,{method,headers:h,...(body===undefined?{}:{body})});
 Object.defineProperty(r,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});
 return r;
};
// Real wall clock: the mounted composition uses Date.now and enforces the 24h skew bound.
const NOW=Date.now();

test('mounted workspace metadata over real D1: routes, CORS, sessions, edits',async()=>{
 const {proxy,db}=await d1(),worker=createAuthOnlyWorker(),e=env(db),ctx={waitUntil(){}};
 try{
  const {access,ownerId}=await account(db);
  const friend=await account(db,'friend@example.com');
  await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e1',?,'svc','Old',?)").bind(ownerId,NOW).run();
  await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('shared',?,'svc','Shared',?)").bind(friend.ownerId,NOW).run();
  await db.prepare("INSERT INTO entry_shares(entry_id,recipient_id,created_at) VALUES ('shared',?,?)").bind(ownerId,NOW).run();
  // Route allowlist: unknown sibling is 404, mounted paths are not.
  assert.equal((await worker.fetch(req('/v1/manage/workspace/nope',{headers:{Authorization:'Bearer '+access}}),e,ctx)).status,404);
  // CORS preflight for both mounted routes.
  for(const p of ['/v1/manage/workspace/bootstrap','/v1/manage/workspace/metadata'])assert.equal((await worker.fetch(req(p,{method:'OPTIONS',headers:{'Access-Control-Request-Method':p.endsWith('bootstrap')?'GET':'POST','Access-Control-Request-Headers':'authorization, content-type'}}),e,ctx)).status,204);
  // GET bootstrap through web auth: baseline + reader row in one snapshot.
  let boot=await(await worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+access}}),e,ctx)).json();
  assert.equal(typeof boot.revision,'string');assert.equal(typeof boot.serverTime,'number');
  const own=boot.entries.find(x=>x.entry==='e1'),shared=boot.entries.find(x=>x.entry==='shared');
  assert.equal(own.role,'owner');assert.equal(own.label,'Old');assert.equal(own.account,'');
  assert.equal(shared.role,'reader');assert.equal(shared.label,'Shared');
  // POST a single winning edit through web auth.
  const edit={owner:ownerId,entry:'e1',incarnation:own.incarnation,field:'label',value:'New',editedAt:NOW-5000,device:'dev1',operation:'op1'};
  const wr=await worker.fetch(req('/v1/manage/workspace/metadata',{method:'POST',headers:{Authorization:'Bearer '+access,'Content-Type':'application/json'},body:JSON.stringify({edits:[edit]})}),e,ctx);
  assert.equal(wr.status,200);assert.equal((await wr.json()).winners[0].value,'New');
  boot=await(await worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+access}}),e,ctx)).json();
  assert.equal(boot.entries.find(x=>x.entry==='e1').label,'New','baseline read in the same snapshot as winners');
  // Typed clock_skew with exact two-key body.
  const skew=await worker.fetch(req('/v1/manage/workspace/metadata',{method:'POST',headers:{Authorization:'Bearer '+access,'Content-Type':'application/json'},body:JSON.stringify({edits:[{...edit,editedAt:NOW+90000000,operation:'op-skew'}]})}),e,ctx);
  assert.equal(skew.status,400);const skewBody=await skew.json();
  assert.deepEqual(Object.keys(skewBody).sort(),['error','serverTime']);assert.equal(skewBody.error,'clock_skew');
  // Bounded payload.
  const big=await worker.fetch(req('/v1/manage/workspace/metadata',{method:'POST',headers:{Authorization:'Bearer '+access,'Content-Type':'application/json'},body:'{"edits":['+' '.repeat(5000)+'}'}),e,ctx);
  assert.equal(big.status,413);
  // Reader normalization and authority: label is owner-only.
  const rl=await worker.fetch(req('/v1/manage/workspace/metadata',{method:'POST',headers:{Authorization:'Bearer '+access,'Content-Type':'application/json'},body:JSON.stringify({edits:[{owner:ownerId,entry:'shared',incarnation:shared.incarnation,field:'label',value:'Nope',editedAt:NOW-4000,device:'dev1',operation:'op-r1'}]})}),e,ctx);
  assert.equal(rl.status,403);assert.equal((await rl.json()).error,'scope_revoked');
  // Stale generation: bump the recipient generation, the old incarnation dies.
  await db.prepare("INSERT INTO recipient_access_generations(entry_id,recipient_id,generation) VALUES ('shared',?,1)").bind(ownerId).run();
  const stale=await worker.fetch(req('/v1/manage/workspace/metadata',{method:'POST',headers:{Authorization:'Bearer '+access,'Content-Type':'application/json'},body:JSON.stringify({edits:[{owner:ownerId,entry:'shared',incarnation:shared.incarnation,field:'pinned',value:true,editedAt:NOW-4000,device:'dev1',operation:'op-r2'}]})}),e,ctx);
  assert.equal(stale.status,404);assert.equal((await stale.json()).error,'incarnation_changed');
  // Access revoked interleave: the share disappears from bootstrap and edits 404.
  await db.prepare("UPDATE entry_shares SET revoked_at=? WHERE entry_id='shared' AND recipient_id=?").bind(NOW,ownerId).run();
  boot=await(await worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+access}}),e,ctx)).json();
  assert.equal(boot.entries.some(x=>x.entry==='shared'),false);
  // Session revoked: 401.
  await db.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=(SELECT device_id FROM device_sessions WHERE owner_id=? LIMIT 1)').bind(NOW,ownerId).run();
  assert.equal((await worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+access}}),e,ctx)).status,401);
  // Android session (originless) on the native-enabled composition.
  const android=await account(db,'droid@example.com','android');
  await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e9',?,'svc','Droid',?)").bind(android.ownerId,NOW).run();
  const ab=await worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+android.access},origin:null}),e,ctx);
  assert.equal(ab.status,200);
  // Android POST edit through the same composition.
  const aboot=await ab.json(),ae=aboot.entries.find(x=>x.entry==='e9');
  const aw=await worker.fetch(req('/v1/manage/workspace/metadata',{method:'POST',headers:{Authorization:'Bearer '+android.access,'Content-Type':'application/json'},body:JSON.stringify({edits:[{owner:android.ownerId,entry:'e9',incarnation:ae.incarnation,field:'label',value:'Droid renamed',editedAt:NOW-3000,device:'devA',operation:'op-a1'}]}),origin:null}),e,ctx);
  assert.equal(aw.status,200);assert.equal((await aw.json()).winners[0].value,'Droid renamed');
  // No readiness gate: originless android requests are handled natively like any other.
  const workerNoNative=createAuthOnlyWorker(),envNoNative=env(db);delete envNoNative.NATIVE_AUTH_ENABLED;
  assert.equal((await workerNoNative.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+android.access},origin:null}),envNoNative,ctx)).status,200);
  // Populated descriptor: real catalog service, custom-totp naming, seed digits.
  const viewer3=await account(db,'v3@example.com');
  await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e3',?,'svc','Mail',?)").bind(viewer3.ownerId,NOW).run();
  await db.prepare("INSERT INTO services(service_id,name,icon_key) VALUES ('svc','Example Service','icon-x')").run();
  await db.prepare("INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES (?,'e3','{}',?,?)").bind(viewer3.ownerId,NOW,NOW).run();
  await db.prepare("UPDATE entries SET catalog_id='example',issuer='Example Corp' WHERE entry_id='e3'").run();
  await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e10',?,'custom-totp','My Bank',?)").bind(viewer3.ownerId,NOW).run();
  const before=await(await worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+viewer3.access}}),e,ctx)).json();
  const pop=before.entries.find(x=>x.entry==='e3'),cust=before.entries.find(x=>x.entry==='e10');
  assert.deepEqual({serviceId:pop.serviceId,serviceName:pop.serviceName,iconKey:pop.iconKey,catalogId:pop.catalogId,issuer:pop.issuer,totp:pop.totp,digits:pop.digits},{serviceId:'svc',serviceName:'Example Service',iconKey:'icon-x',catalogId:'example',issuer:'Example Corp',totp:true,digits:null});
  assert.equal(cust.serviceName,'My Bank','custom-totp names the entry label');
  await db.prepare("UPDATE totp_seeds SET digits=8 WHERE entry_id='e3'").run();
  const after=await(await worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:{Authorization:'Bearer '+viewer3.access}}),e,ctx)).json();
  assert.equal(after.entries.find(x=>x.entry==='e3').digits,8);
  assert.notEqual(after.revision,before.revision,'descriptor change moves the revision');
 }finally{await proxy.dispose?.();}
});

test('body-in-flight session revocation loses the mid-request re-auth',async()=>{
 const {proxy,db}=await d1(),worker=createAuthOnlyWorker(),e=env(db),ctx={waitUntil(){}};
 try{
  const {access,ownerId,deviceId}=await account(db,'rev@example.com');
  await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e1',?,'svc','Old',?)").bind(ownerId,NOW).run();
  // The body stream revokes the device session DURING the read, before the
  // handler's post-body re-authentication.
  const stream=new ReadableStream({start(c){c.enqueue(new TextEncoder().encode(JSON.stringify({edits:[{owner:ownerId,entry:'e1',incarnation:'x',field:'label',value:'V',editedAt:NOW-1000,device:'d',operation:'op-rev'}]})));db.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=?').bind(NOW,deviceId).run().finally(()=>c.close());}});
  const r=new Request(API+'/v1/manage/workspace/metadata',{method:'POST',headers:{'CF-Connecting-IP':'192.0.2.1',Origin:APP,Authorization:'Bearer '+access,'Content-Type':'application/json'},body:stream,duplex:'half'});
  Object.defineProperty(r,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});
  const res=await worker.fetch(r,e,ctx);
  assert.equal(res.status,401);
  assert.equal((await res.json()).error,'session_required');
 }finally{await proxy.dispose?.();}
});

test('bounded bootstrap: exactly 5000 complete, 5001 typed entries refusal, 100001 winners typed refusal',async()=>{
 const {proxy,db}=await d1(),worker=createAuthOnlyWorker(),e=env(db),ctx={waitUntil(){}};
 try{
  const big=await account(db,'big@example.com'),hdr={Authorization:'Bearer '+big.access};
  const boot=()=>worker.fetch(req('/v1/manage/workspace/bootstrap',{headers:hdr}),e,ctx);
  const fill=(from,to)=>db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) WITH RECURSIVE seq(n) AS (SELECT ?3 UNION ALL SELECT n+1 FROM seq WHERE n<?4) SELECT 'b'||CAST(n AS INTEGER),?1,'custom-totp','Entry '||CAST(n AS INTEGER),?2 FROM seq").bind(big.ownerId,NOW,from,to).run();
  await fill(1,5000);
  let t=Date.now();
  const full=await(await boot()).json();
  console.log('bootstrap with exactly 5000 entries:',Date.now()-t,'ms');
  assert.equal(full.entries.length,5000);
  assert.equal(full.complete,true);
  assert.deepEqual(full.limits,{entries:5000,winners:100000,bytes:4194304});
  await fill(5001,5001);
  const over=await boot();
  assert.equal(over.status,413);
  assert.deepEqual(await over.json(),{error:'workspace_snapshot_too_large',bound:'entries',limit:5000});
  await db.prepare("DELETE FROM entries WHERE entry_id='b5001'").run();
  t=Date.now();
  await db.prepare("INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<100001) SELECT ?1,'b1','k'||CAST(n AS INTEGER),'1',?2,'d','o'||CAST(n AS INTEGER),?2 FROM seq").bind(big.ownerId,NOW).run();
  console.log('100001 winner rows inserted:',Date.now()-t,'ms');
  const wover=await boot();
  assert.equal(wover.status,413);
  assert.deepEqual(await wover.json(),{error:'workspace_snapshot_too_large',bound:'winners',limit:100000});
 }finally{await proxy.dispose?.();}
});

test('mounted Android tag definition replay uses original stamp and tombstones',async()=>{
 const {proxy,db}=await d1(),worker=createAuthOnlyWorker(),e=env(db),ctx={waitUntil(){}};
 try{
  const owner=await account(db,'tag-fixture@example.com','android');
  const now=Date.now();
  const post=(edit)=>worker.fetch(req('/v1/manage/workspace/metadata',{method:'POST',headers:{Authorization:'Bearer '+owner.access,'Content-Type':'application/json'},body:JSON.stringify({tagEdits:[edit]}),origin:null}),e,ctx);
  const base={owner:owner.ownerId,tag:'fixture-tag',action:'createTag',value:'Fixture locally created',editedAt:now-2,device:'devA',operation:'create'};
  const created=await post(base);
  assert.equal(created.status,200);
  assert.deepEqual((await created.json()).tagWinners[0],{owner:owner.ownerId,tag:base.tag,value:base.value,editedAt:base.editedAt,device:base.device,operation:base.operation,deleted:false});
  const newer=await post({...base,action:'renameTag',value:'New label',editedAt:now,operation:'rename'});assert.equal(newer.status,200);
  const removed=await post({...base,action:'deleteTag',value:null,editedAt:now-20,operation:'remove'});assert.equal(removed.status,200);assert.equal((await removed.json()).tagWinners[0].deleted,true);
  const late=await post({...base,action:'renameTag',value:'Late',editedAt:now+20,operation:'late'});assert.equal(late.status,200);assert.equal((await late.json()).tagWinners[0].deleted,true);
  await db.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=?').bind(Date.now(),owner.deviceId).run();
  assert.equal((await post({...base,tag:'after-revocation'})).status,401);
 }finally{await proxy.dispose();}
});
