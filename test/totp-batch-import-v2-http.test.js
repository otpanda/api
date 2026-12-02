import test from 'node:test';import assert from 'node:assert/strict';
import {database as sqliteDatabase} from './sqlite-helper.js';
const database=process.env.IMPORT_LOCAL_D1==='1'?(await import('../tool/local-d1-fixture.mjs')).localDatabase:sqliteDatabase;import {SeedCipher} from '../src/seed-cipher.js';import {createTotpBatchImportHttp,MAX_BATCH_ITEMS} from '../src/totp-batch-import-http.js';
// Synthetic secrets only.
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',NONCE='AAAAAAAAAAAAAAAAAAAAAA',S1='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const uri=(n,extra='')=>`otpauth://totp/Ex:${n}?secret=${S1}&issuer=Ex${extra}`;
async function fixture({now=59000}={}){
 const db=await database();await db.prepare('INSERT INTO accounts VALUES (?,?)').bind('owner',0).run();await db.prepare('INSERT INTO account_security(owner_id) VALUES (?)').bind('owner').run();
 await db.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES ('provider','owner','google','https://accounts.google.com','subject','synthetic@example.test',0)").run();
 await db.prepare("INSERT INTO device_sessions(device_id,owner_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES ('device','owner','provider',0,'web',0,0,9999999999999)").run();
 await db.prepare("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES ('fakecred','owner',x'00',0,'[]','singleDevice',0,0)").run();
 await db.prepare("INSERT INTO account_emails(owner_id,email,verified_at,updated_at) VALUES ('owner','synthetic@example.test',0,0)").run();
 let actor={ownerId:'owner',deviceId:'device',generation:0,clientKind:'web',expiresAt:9999999999999},clock=now,hook=()=>{};
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']),cipher=new SeedCipher({keys:new Map([['test',key]]),activeKeyId:'test'});
 const seen=[];
 const passkeys={begin:async a=>{seen.push(['begin',a]);return{token:'tok'+seen.length,options:{},expiresAt:1};},finishAuthentication:async a=>{seen.push(['finish',a]);return a.token==='bad'?undefined:{generation:0};}};
 const http=createTotpBatchImportHttp({db,sessions:{authenticate:async t=>t==='access'?actor:undefined},getSeedCipher:async()=>{await hook();return cipher;},clock:()=>clock,passkeys});
 const call=(step,body,headers={})=>http.fetch(new Request(API+'/v1/manage/totp/'+step,{method:'POST',headers:{Origin:APP,Authorization:'Bearer access','Content-Type':'application/json',...headers},body:JSON.stringify(body)}),{clientAddress:'t'+Math.random()});
 const count=async t=>(await db.prepare('SELECT count(*) n FROM '+t).first()).n;
 return{db,cipher,key,seen,call,count,setActor:v=>actor=v,setHook:v=>hook=v,setClock:v=>clock=v};
}
const items=n=>Array.from({length:n},(_,i)=>({label:'Acct '+i,account:'a'+i+'@example.test',secret:uri('a'+i,i%2?'&digits=7&period=60':'')}));
const V2='v2:'+NONCE;
const begin=(f,it=items(2),nonce=V2)=>f.call('batch-begin',{protocol:2,items:it,batchNonce:nonce});
const finish=(f,id,it=items(2),nonce=V2)=>f.call('batch-finish',{protocol:2,admissionId:id,items:it,batchNonce:nonce,token:'tok',response:{}});
const fence=(f,id,nonce=V2)=>f.call('batch-outcome',{protocol:2,admissionId:id,batchNonce:nonce,fence:true});

test('protocol2 admission commit and durable receipt reconciliation',async()=>{const f=await fixture();try{const b=await(await begin(f)).json();assert.equal(b.protocol,2);assert.match(b.admissionId,/^[-\w]{32}$/);assert.equal((await finish(f,b.admissionId)).status,201);assert.equal(await f.count('entries'),2);const outcome=await(await fence(f,b.admissionId)).json();assert.equal(outcome.status,'saved');assert.equal(outcome.entryIds.length,2);}finally{await f.db.sqlite.close();}});
test('fence before finish, including in encryption race, rolls back all writes',async()=>{const f=await fixture();try{const b=await(await begin(f)).json();f.setHook(async()=>{assert.equal((await(await fence(f,b.admissionId)).json()).status,'fenced');});assert.equal((await finish(f,b.admissionId)).status,409);for(const t of ['entries','totp_seeds','totp_batch_imports'])assert.equal(await f.count(t),0);}finally{await f.db.sqlite.close();}});
test('account cap refuses new begin but never fences capacity; arbitrary identities allocate nothing',async()=>{const f=await fixture();try{let first;for(let n=0;n<4;n++){const b=await(await begin(f,items(2),'v2:'+String(n).repeat(32))).json();first??=b.admissionId;assert.ok(b.admissionId);}assert.equal((await begin(f)).status,429);assert.equal(await f.count('totp_import_admissions'),4);assert.equal((await(await fence(f,first,'v2:'+'0'.repeat(32))).json()).status,'fenced');assert.equal((await(await fence(f,'Z'.repeat(32))).json()).status,'fenced');assert.equal(await f.count('totp_import_admissions'),4);}finally{await f.db.sqlite.close();}});
test('expiry is database-time at transaction, stale JS clock cannot extend authority',async()=>{const f=await fixture();try{const b=await(await begin(f)).json();f.setClock(1);f.setHook(()=>f.db.prepare('UPDATE totp_import_admissions SET expires_at=0 WHERE admission_id=?').bind(b.admissionId).run());assert.equal((await finish(f,b.admissionId)).status,409);assert.equal(await f.count('entries'),0);assert.equal((await(await fence(f,b.admissionId)).json()).status,'fenced');}finally{await f.db.sqlite.close();}});
test('expiry sweep and same-nonce readmission cannot revive old admission',async()=>{const f=await fixture();try{const old=await(await begin(f)).json();await f.db.prepare('UPDATE totp_import_admissions SET expires_at=0').run();const fresh=await(await begin(f)).json();assert.notEqual(old.admissionId,fresh.admissionId);assert.equal((await finish(f,old.admissionId)).status,409);assert.equal((await fence(f,old.admissionId)).status,409);assert.equal((await finish(f,fresh.admissionId)).status,201);}finally{await f.db.sqlite.close();}});
test('legacy namespace cannot race protocol2, old plain outcomes stay none',async()=>{const f=await fixture();try{const b=await(await begin(f)).json();assert.equal((await f.call('batch-finish',{batchNonce:V2,items:items(2),token:'tok',response:{}})).status,400);assert.equal((await f.call('batch-finish',{protocol:2,batchNonce:NONCE,admissionId:b.admissionId,items:items(2),token:'tok',response:{}})).status,400);assert.equal((await(await f.call('batch-outcome',{batchNonce:NONCE})).json()).status,'none');assert.equal(await f.count('entries'),0);}finally{await f.db.sqlite.close();}});
test('global cap refuses new admission but recovery allocates zero',async()=>{const f=await fixture();try{await f.db.prepare("INSERT INTO totp_import_admissions(owner_id,admission_id,batch_nonce,device_id,generation,digest,expires_at,fenced) SELECT 'owner','id'||value,'nonce'||value,'device',0,'digest',unixepoch()*1000+120000,0 FROM json_each(?1)").bind(JSON.stringify(Array.from({length:256},(_,i)=>i))).run();assert.equal((await begin(f)).status,429);assert.equal((await(await fence(f,'Z'.repeat(32))).json()).status,'fenced');assert.equal(await f.count('totp_import_admissions'),256);}finally{await f.db.sqlite.close();}});
test('real ceremony binds admission identity, same-nonce rebegin rejects first proof',async()=>{const {authenticator}=await import('./passkey-fixture.js'),{PasskeyService}=await import('../src/passkey-service.js');const f=await fixture();try{const a=authenticator(),c=a.credential;await f.db.prepare("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES (?,'owner',?,0,'[]','singleDevice',0,0)").bind(c.id,Array.from(c.publicKey)).run();const http=createTotpBatchImportHttp({db:f.db,sessions:{authenticate:async()=>({ownerId:'owner',deviceId:'device',generation:0,clientKind:'web',expiresAt:9999999999999})},getSeedCipher:async()=>f.cipher,clock:()=>59000,passkeys:new PasskeyService(f.db,{clock:()=>59000})});const send=(s,v)=>http.fetch(new Request(API+'/v1/manage/totp/'+s,{method:'POST',headers:{Origin:APP,Authorization:'Bearer access','Content-Type':'application/json'},body:JSON.stringify(v)}),{clientAddress:'real'+Math.random()});const it=items(2),request={protocol:2,items:it,batchNonce:V2};const old=await(await send('batch-begin',request)).json();await f.db.prepare('UPDATE totp_import_admissions SET expires_at=0').run();const fresh=await(await send('batch-begin',request)).json();assert.notEqual(old.admissionId,fresh.admissionId);const signed=a.assertion({expected:old.options.challenge});assert.equal((await send('batch-finish',{...request,admissionId:fresh.admissionId,token:old.token,response:signed})).status,403);assert.equal(await f.count('entries'),0);const next=await(await send('batch-begin',request)).json(),proof=a.assertion({expected:next.options.challenge,counter:2});assert.equal((await send('batch-finish',{...request,admissionId:next.admissionId,token:next.token,response:proof})).status,201);}finally{await f.db.sqlite.close();}});
test('two admissions same nonce commit once, changed payload conflicts, fence reads saved',async()=>{const f=await fixture();try{const a=await(await begin(f)).json(),b=await(await begin(f)).json();assert.equal((await finish(f,a.admissionId)).status,201);assert.equal((await finish(f,b.admissionId)).status,200);assert.equal(await f.count('entries'),2);const changed=items(2);changed[0].label='Different';assert.equal((await finish(f,b.admissionId,changed)).status,409);assert.equal((await(await fence(f,b.admissionId)).json()).status,'saved');assert.equal((await(await begin(f)).json()).status,'saved');}finally{await f.db.sqlite.close();}});
test('fence cannot mutate a known admission under mismatched nonce/device',async()=>{const f=await fixture();try{const a=await(await begin(f)).json();assert.equal((await fence(f,a.admissionId,'v2:'+'Z'.repeat(32))).status,409);assert.equal((await f.db.prepare('SELECT fenced FROM totp_import_admissions WHERE admission_id=?').bind(a.admissionId).first()).fenced,0);f.setActor({ownerId:'owner',deviceId:'other',generation:0,clientKind:'web',expiresAt:9999999999999});assert.equal((await fence(f,a.admissionId)).status,409);}finally{await f.db.sqlite.close();}});
test('same nonce permits one active identity; different payload refuses before proof',async()=>{const f=await fixture();try{const x=items(2),y=items(2);y[0].label='Changed';const a=await(await begin(f,x)).json();assert.equal((await begin(f,y)).status,409);const b=await(await begin(f,x)).json();assert.equal(a.admissionId,b.admissionId);assert.equal(await f.count('totp_import_admissions'),1);assert.equal((await(await fence(f,a.admissionId)).json()).status,'fenced');assert.equal((await finish(f,b.admissionId,x)).status,409);assert.equal((await begin(f,x)).status,409);assert.equal(await f.count('entries'),0);}finally{await f.db.sqlite.close();}});
test('nonce max is total64, not67',async()=>{const f=await fixture();try{const ok='v2:'+'A'.repeat(61),bad='v2:'+'A'.repeat(62);const a=await(await begin(f,items(2),ok)).json();assert.ok(a.admissionId);assert.equal((await finish(f,a.admissionId,items(2),ok)).status,201);assert.equal((await begin(f,items(2),bad)).status,400);}finally{await f.db.sqlite.close();}});
test('old fence after readmitted winner is unknown conflict, never false notSaved',async()=>{const f=await fixture();try{const old=await(await begin(f)).json();await fence(f,old.admissionId);assert.equal((await begin(f)).status,409);await f.db.prepare('UPDATE totp_import_admissions SET expires_at=0').run();const fresh=await(await begin(f)).json();assert.equal((await finish(f,fresh.admissionId)).status,201);await f.db.prepare('DELETE FROM totp_import_admissions').run();const oldResult=await fence(f,old.admissionId);assert.equal(oldResult.status,409);assert.equal((await oldResult.json()).error,'identity_conflict');assert.equal((await(await fence(f,fresh.admissionId)).json()).status,'saved');}finally{await f.db.sqlite.close();}});

test('two real ceremonies for same admission commit only one logical batch',async()=>{const {authenticator}=await import('./passkey-fixture.js'),{PasskeyService}=await import('../src/passkey-service.js');const f=await fixture();try{const a=authenticator(),c=a.credential;await f.db.prepare("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES (?,'owner',?,0,'[]','singleDevice',0,0)").bind(c.id,Array.from(c.publicKey)).run();const h=createTotpBatchImportHttp({db:f.db,sessions:{authenticate:async()=>({ownerId:'owner',deviceId:'device',generation:0,clientKind:'web',expiresAt:9999999999999})},getSeedCipher:async()=>f.cipher,clock:()=>59000,passkeys:new PasskeyService(f.db,{clock:()=>59000})});const send=(s,b)=>h.fetch(new Request(API+'/v1/manage/totp/'+s,{method:'POST',headers:{Origin:APP,Authorization:'Bearer access','Content-Type':'application/json'},body:JSON.stringify(b)}),{clientAddress:'two'+Math.random()});const b={protocol:2,batchNonce:V2,items:items(2)},x=await(await send('batch-begin',b)).json(),y=await(await send('batch-begin',b)).json();assert.equal(x.admissionId,y.admissionId);const one=await send('batch-finish',{...b,admissionId:x.admissionId,token:x.token,response:a.assertion({expected:x.options.challenge})});assert.equal(one.status,201);const two=await send('batch-finish',{...b,admissionId:y.admissionId,token:y.token,response:a.assertion({expected:y.options.challenge,counter:2})});assert.equal(two.status,200);assert.equal(await f.count('entries'),2);assert.equal(await f.count('totp_batch_imports'),1);}finally{await f.db.sqlite.close();}});
test('already verified old continuation cannot adopt fresh admission after expiry/readmission',async()=>{const f=await fixture();try{const old=await(await begin(f)).json();let fresh;f.setHook(async()=>{await f.db.prepare('UPDATE totp_import_admissions SET expires_at=0').run();fresh=await(await begin(f)).json();assert.notEqual(old.admissionId,fresh.admissionId);f.setHook(()=>{});});assert.equal((await finish(f,old.admissionId)).status,409);assert.equal(await f.count('entries'),0);assert.equal((await finish(f,fresh.admissionId)).status,201);assert.equal(await f.count('entries'),2);}finally{await f.db.sqlite.close();}});

test('concurrent owner admissions enforce cap in database',async()=>{const f=await fixture();try{
 const results=await Promise.all(Array.from({length:12},(_,i)=>begin(f,items(1),'v2:'+String(i).padStart(32,'0'))));
 assert.equal(results.filter(r=>r.status===200).length,4);assert.equal(results.filter(r=>r.status===429).length,8);assert.equal(await f.count('totp_import_admissions'),4);
}finally{await f.db.sqlite.close();}});

test('seed insertion fault rolls back protocol2 receipt and entries in D1 batch',async()=>{const f=await fixture();try{
 const b=await(await begin(f)).json();await f.db.prepare("CREATE TRIGGER synthetic_v2_abort BEFORE INSERT ON totp_seeds BEGIN SELECT RAISE(ABORT,'synthetic rollback'); END").run();
 assert.equal((await finish(f,b.admissionId)).status,503);assert.equal(await f.count('entries'),0);assert.equal(await f.count('totp_seeds'),0);assert.equal(await f.count('totp_batch_imports'),0);
 await f.db.prepare('DROP TRIGGER synthetic_v2_abort').run();assert.equal((await(await fence(f,b.admissionId)).json()).status,'fenced');assert.equal((await finish(f,b.admissionId)).status,409);
}finally{await f.db.sqlite.close();}});

const recover=(f,id,nonce=V2)=>f.call('batch-recover',{protocol:2,admissionId:id,batchNonce:nonce,recover:true});
test('cross-session recovery is readonly pending then exact saved without new proof',async()=>{const f=await fixture();try{
 const b=await(await begin(f)).json();
 f.setActor({ownerId:'owner',deviceId:'replacement',generation:0,clientKind:'web',expiresAt:9999999999999});
 const before=await f.db.prepare('SELECT total_changes() n').first();
 const pending=await(await recover(f,b.admissionId)).json();assert.equal(pending.status,'pending');assert.ok(pending.retryAfterMs>0&&pending.retryAfterMs<=120000);
 assert.equal((await f.db.prepare('SELECT total_changes() n').first()).n,before.n+1);// parent address rate counter only
 assert.equal(f.seen.length,1);assert.equal((await f.db.prepare('SELECT fenced FROM totp_import_admissions').first()).fenced,0);
 f.setActor({ownerId:'owner',deviceId:'device',generation:0,clientKind:'web',expiresAt:9999999999999});assert.equal((await finish(f,b.admissionId)).status,201);
 f.setActor({ownerId:'owner',deviceId:'replacement',generation:0,clientKind:'web',expiresAt:9999999999999});
 const saved=await(await recover(f,b.admissionId)).json();assert.equal(saved.status,'saved');assert.equal(saved.entryIds.length,2);
 assert.equal((await recover(f,'Z'.repeat(32))).status,409);
}finally{await f.db.sqlite.close();}});
test('readonly recovery expiry or swept absence terminal, old identity cannot revive',async()=>{const f=await fixture();try{
 const old=await(await begin(f)).json();await f.db.prepare('UPDATE totp_import_admissions SET expires_at=0').run();
 assert.equal((await(await recover(f,old.admissionId)).json()).status,'not_saved');
 const fresh=await(await begin(f)).json();assert.notEqual(old.admissionId,fresh.admissionId);
 assert.equal((await(await recover(f,old.admissionId)).json()).status,'not_saved');
 assert.equal((await finish(f,old.admissionId)).status,409);assert.equal((await finish(f,fresh.admissionId)).status,201);
 assert.equal((await recover(f,old.admissionId)).status,409);
}finally{await f.db.sqlite.close();}});
test('recover snapshot during held encryption stays pending and later returns saved',async()=>{const f=await fixture();try{
 const b=await(await begin(f)).json();let observed;
 f.setHook(async()=>{observed=await(await recover(f,b.admissionId)).json();});
 assert.equal((await finish(f,b.admissionId)).status,201);assert.equal(observed.status,'pending');
 assert.equal((await(await recover(f,b.admissionId)).json()).status,'saved');
}finally{await f.db.sqlite.close();}});
test('recover owner and exact shapes fail closed without revealing another owner receipt',async()=>{const f=await fixture();try{
 const b=await(await begin(f)).json();assert.equal((await finish(f,b.admissionId)).status,201);
 assert.equal((await f.call('batch-recover',{protocol:2,admissionId:b.admissionId,batchNonce:V2,recover:true,ownerId:'owner'})).status,400);
 f.setActor({ownerId:'other',deviceId:'other',generation:0,clientKind:'web',expiresAt:9999999999999});
 assert.deepEqual(await(await recover(f,b.admissionId)).json(),{status:'not_saved'});
}finally{await f.db.sqlite.close();}});

test('recover legacy nullable receipt is conflict, never absence',async()=>{const f=await fixture();try{
 await f.db.prepare('INSERT INTO totp_batch_imports(owner_id,batch_nonce,action_digest,entry_ids,created_at) VALUES (?,?,?,?,?)').bind('owner',V2,'0'.repeat(64),'[]',0).run();
 const r=await recover(f,'Z'.repeat(32));assert.equal(r.status,409);assert.equal((await r.json()).error,'identity_conflict');
}finally{await f.db.sqlite.close();}});
test('recover uses SQL expiry boundary and fence without cancelling live admission',async()=>{const f=await fixture();try{
 const b=await(await begin(f)).json();f.setClock(9999999999999);
 assert.equal((await(await recover(f,b.admissionId)).json()).status,'pending');
 await f.db.prepare('UPDATE totp_import_admissions SET expires_at=unixepoch()*1000').run();
 assert.equal((await(await recover(f,b.admissionId)).json()).status,'not_saved');assert.equal((await finish(f,b.admissionId)).status,409);
 const fresh=await(await begin(f)).json();await fence(f,fresh.admissionId);
 assert.equal((await(await recover(f,fresh.admissionId)).json()).status,'not_saved');
}finally{await f.db.sqlite.close();}});
test('recover after commit rollback retains pending admission until authoritative expiry',async()=>{const f=await fixture();try{
 const b=await(await begin(f)).json();await f.db.prepare("CREATE TRIGGER recover_abort BEFORE INSERT ON totp_seeds BEGIN SELECT RAISE(ABORT,'synthetic'); END").run();
 assert.equal((await finish(f,b.admissionId)).status,503);assert.equal((await(await recover(f,b.admissionId)).json()).status,'pending');assert.equal(await f.count('totp_batch_imports'),0);
 await f.db.prepare('UPDATE totp_import_admissions SET expires_at=0').run();assert.equal((await(await recover(f,b.admissionId)).json()).status,'not_saved');
}finally{await f.db.sqlite.close();}});
test('recover rejects no auth and wrong origin, request contains no seed values',async()=>{const f=await fixture();try{
 const body={protocol:2,admissionId:'Z'.repeat(32),batchNonce:V2,recover:true};
 assert.equal((await f.call('batch-recover',body,{Authorization:'Bearer invalid'})).status,401);
 assert.equal((await f.call('batch-recover',body,{Origin:'https://other.test'})).status,403);
 assert.equal((await f.call('batch-recover',{...body,items:items(1)})).status,400);
}finally{await f.db.sqlite.close();}});

test('authenticated real runtime dispatch reaches v2 recover, v1 shape rejects without write',async()=>{const f=await fixture();try{
 const {generateAccessToken,digestSecret,digestToHex}=await import('../src/tokens.js');const {createIdentityRuntime}=await import('../src/identity-runtime.js');
 const access=generateAccessToken();await f.db.prepare('INSERT INTO device_access_handles(handle_id,secret_digest,device_id,created_at,expires_at) VALUES (?,?,?,?,?)').bind(access.tokenId,digestToHex(await digestSecret(access.secret)),'device',0,9999999999999).run();
 const b=await(await begin(f)).json();const app=createIdentityRuntime({db:f.db,keys:new Map([['test',f.key]]),activeKeyId:'test',trustedRequestKey:()=> '192.0.2.1',clock:()=>59000,transfer:{batchImport:true}});
 const send=body=>app.fetch(new Request(API+'/v1/manage/totp/batch-recover',{method:'POST',headers:{Origin:APP,Authorization:'Bearer '+access.token,'Content-Type':'application/json'},body:JSON.stringify(body)}));
 const request={protocol:2,admissionId:b.admissionId,batchNonce:V2,recover:true};
 assert.equal((await(await send(request)).json()).status,'pending');assert.equal((await finish(f,b.admissionId)).status,201);assert.equal((await(await send(request)).json()).status,'saved');
 assert.equal((await send({batchNonce:NONCE})).status,400);assert.equal(await f.count('entries'),2);assert.equal(await f.count('totp_batch_imports'),1);
}finally{await f.db.sqlite.close();}});

const ADM='a'.repeat(32);
const begin3=(f,it=items(2),nonce=V2,admission=ADM)=>f.call('batch-begin',{protocol:3,admissionId:admission,items:it,batchNonce:nonce});
const fence3=(f,id=ADM,nonce=V2)=>f.call('batch-outcome',{protocol:3,admissionId:id,batchNonce:nonce,fence:true});
const recover3=(f,id=ADM,nonce=V2)=>f.call('batch-recover',{protocol:3,admissionId:id,batchNonce:nonce,recover:true});
test('protocol3 begin saves without any passkey ceremony, even with no passkey enrolled',async()=>{const f=await fixture();try{
 await f.db.prepare('DELETE FROM passkey_credentials').run();
 const r=await begin3(f);assert.equal(r.status,201);
 const b=await r.json();assert.equal(b.status,'saved');assert.equal(b.protocol,3);assert.equal(b.admissionId,ADM);assert.equal(b.entryIds.length,2);
 assert.equal(f.seen.length,0);// passkey service never called
 assert.equal(await f.count('entries'),2);assert.equal(await f.count('totp_seeds'),2);assert.equal(await f.count('totp_batch_imports'),1);assert.equal(await f.count('totp_import_admissions'),0);
 assert.equal((await begin(f,items(2),'v2:'+'B'.repeat(32))).status,409);// protocol 2 still requires a passkey
}finally{await f.db.sqlite.close();}});
test('protocol3 repeated begin returns the stored batch, changed payload conflicts',async()=>{const f=await fixture();try{
 const first=await(await begin3(f)).json();
 const again=await begin3(f);assert.equal(again.status,200);
 const b=await again.json();assert.equal(b.status,'saved');assert.equal(b.protocol,3);assert.deepEqual(b.entryIds,first.entryIds);
 assert.equal(await f.count('entries'),2);
 const changed=items(2);changed[0].label='Different';assert.equal((await begin3(f,changed)).status,409);
 const other=await begin3(f,items(2),V2,'b'.repeat(32));assert.equal(other.status,200);// receipt admission wins on a committed nonce
 assert.equal(await f.count('totp_batch_imports'),1);
}finally{await f.db.sqlite.close();}});
test('protocol3 cap is 200 items and every chunk commits',async()=>{const f=await fixture();try{
 assert.equal((await begin3(f,items(201))).status,400);
 const r=await begin3(f,items(200));assert.equal(r.status,201);
 const b=await r.json();assert.equal(b.entryIds.length,200);
 assert.equal(await f.count('entries'),200);assert.equal(await f.count('totp_seeds'),200);assert.equal(await f.count('totp_batch_imports'),1);
}finally{await f.db.sqlite.close();}});
test('protocol3 outcome and recover reconcile by receipt admission',async()=>{const f=await fixture();try{
 assert.equal((await(await fence3(f)).json()).status,'none');
 assert.equal((await(await recover3(f)).json()).status,'not_saved');
 const saved=await(await begin3(f)).json();
 assert.equal((await(await fence3(f)).json()).status,'saved');
 const rec=await(await recover3(f)).json();assert.equal(rec.status,'saved');assert.deepEqual(rec.entryIds,saved.entryIds);
 assert.equal((await fence3(f,'b'.repeat(32))).status,409);
 assert.equal((await recover3(f,'b'.repeat(32))).status,409);
 f.setActor({ownerId:'other',deviceId:'other',generation:0,clientKind:'web',expiresAt:9999999999999});
 assert.equal((await(await fence3(f)).json()).status,'none');
 assert.equal((await(await recover3(f)).json()).status,'not_saved');
}finally{await f.db.sqlite.close();}});
test('protocol3 insertion fault rolls back receipt, entries and seeds together',async()=>{const f=await fixture();try{
 await f.db.prepare("CREATE TRIGGER synthetic_v3_abort BEFORE INSERT ON totp_seeds BEGIN SELECT RAISE(ABORT,'synthetic rollback'); END").run();
 assert.equal((await begin3(f)).status,503);
 for(const t of ['entries','totp_seeds','totp_batch_imports'])assert.equal(await f.count(t),0);
 await f.db.prepare('DROP TRIGGER synthetic_v3_abort').run();
 assert.equal((await begin3(f)).status,201);assert.equal(await f.count('entries'),2);
}finally{await f.db.sqlite.close();}});
test('protocol3 oversized body and stale session both fail closed',async()=>{const f=await fixture();try{
 const huge=items(200).map(v=>({...v,secret:'A'.repeat(2048)}));
 assert.equal((await begin3(f,huge)).status,400);// over the 256 KiB begin cap, rejected while streaming
 f.setActor({ownerId:'owner',deviceId:'device',generation:1,clientKind:'web',expiresAt:9999999999999});
 assert.equal((await begin3(f)).status,401);// stale generation fails the session assert and rolls back
 assert.equal(await f.count('entries'),0);
}finally{await f.db.sqlite.close();}});
test('protocol1 keeps its 64 KiB body cap after the protocol3 limit rise',async()=>{const f=await fixture();try{
 const big=items(40).map(v=>({...v,secret:'A'.repeat(2048)}));// ~87 KiB: under the 256 KiB stream cap, over the v1 cap
 assert.equal((await f.call('batch-begin',{items:big,batchNonce:NONCE})).status,400);
 assert.equal(await f.count('entries'),0);
}finally{await f.db.sqlite.close();}});
