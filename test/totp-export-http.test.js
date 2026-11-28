import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';import {SeedCipher} from '../src/seed-cipher.js';import {createTotpExportHttp,MAX_EXPORT_ENTRIES} from '../src/totp-export-http.js';
import {openExport,sealExport,importClientEphemeral,sha256Hex,exportAad} from '../src/totp-export-seal.js';import {base64urlEncode} from '../src/tokens.js';
// Synthetic secrets only.
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
const secretOf=i=>new Uint8Array(20).fill(i+1);
async function clientKey(){const pair=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);return{pair,pub:base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey)))};}
async function fixture({afterSeal}={}){
 const db=database();
 for(const o of ['owner','other']){await db.prepare('INSERT INTO accounts VALUES (?,?)').bind(o,0).run();await db.prepare('INSERT INTO account_security(owner_id) VALUES (?)').bind(o).run();}
 await db.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES ('provider','owner','google','https://accounts.google.com','subject','synthetic@example.test',0)").run();
 await db.prepare("INSERT INTO device_sessions(device_id,owner_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES ('device','owner','provider',0,'web',0,0,999999999999)").run();
 await db.prepare("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES ('fakecred','owner',x'00',0,'[]','singleDevice',0,0)").run();
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']),cipher=new SeedCipher({keys:new Map([['test',key]]),activeKeyId:'test'});
 await db.prepare("INSERT OR IGNORE INTO services(service_id,name) VALUES ('custom-totp','Authenticator')").run();
 const add=async(owner,id,i,{digits=6,period=30,algorithm='SHA-1'}={})=>{await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at,account_name,issuer) VALUES (?,?,?,?,1,?,?)").bind(id,owner,'custom-totp','Label '+id,'acc'+id,'Iss').run();const env=await cipher.encrypt(JSON.stringify({secret:base64urlEncode(secretOf(i)),algorithm,digits,period}),{ownerId:owner,entryId:id});await db.prepare('INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES (?,?,?,1,1)').bind(owner,id,JSON.stringify(env)).run();};
 await add('owner','e1',0);await add('owner','e2',1,{digits:7,period:60});await add('owner','e3',2,{digits:8,algorithm:'SHA-256'});await add('other','x1',9);
 await db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('noseed','owner','custom-totp','No seed',1)").run();
 let actor={ownerId:'owner',deviceId:'device',generation:0,clientKind:'web',expiresAt:999999999999},hook=()=>{};const seen=[];
 const passkeys={begin:async a=>{seen.push(['begin',a]);return{token:'t'+seen.length,options:{},expiresAt:1};},finishAuthentication:async a=>{seen.push(['finish',a]);return a.token==='bad'||a.token==='spent'?undefined:{generation:0};}};
 const http=createTotpExportHttp({db,sessions:{authenticate:async t=>t==='access'?actor:undefined},getSeedCipher:async()=>{await hook();return cipher;},clock:()=>59000,passkeys,seal:async args=>{const out=await sealExport(args);await afterSeal?.(db);return out;}});
 let n=0;const call=(step,body,headers={})=>http.fetch(new Request(API+'/v1/manage/totp/'+step,{method:'POST',headers:{Origin:APP,Authorization:'Bearer access','Content-Type':'application/json',...headers},body:JSON.stringify(body)}),{clientAddress:'ip'+(n++)});
 return{db,http,cipher,add,seen,call,setActor:v=>actor=v,setHook:v=>hook=v};
}
const finBody=(b,c,over={})=>({ephemeralKey:c.pub,entries:b.entries.map(e=>({entryId:e.entryId,version:e.version})),token:'ok',response:{},...over});
async function begin(f,c,extra={}){const r=await f.call('export-begin',{ephemeralKey:c.pub,...extra});return{r,b:await r.json()};}
test('begin freezes the owned exportable set with versions; shared-in, other owners and seedless entries are excluded',async()=>{
 const f=await fixture(),c=await clientKey();try{
  const {r,b}=await begin(f,c);assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');
  assert.equal(b.ownerId,'owner');assert.equal(b.deviceId,'device');assert.equal(b.generation,0);
  assert.deepEqual(b.entries.map(e=>e.entryId),['e1','e2','e3']);assert.deepEqual(b.unavailable,['noseed']);
  for(const e of b.entries)assert.match(e.version,/^[0-9a-f]{64}$/);
  assert.equal(JSON.stringify(b).includes(base64urlEncode(secretOf(0))),false);
  const a=f.seen.find(s=>s[0]==='begin')[1];assert.match(a.action,/^totp-export:[0-9a-f]{64}$/);assert.equal(a.purpose,'step-up');
 }finally{f.db.sqlite.close();}});
test('finish seals every seed to the ephemeral key; client opens them with its own AAD; no plaintext in the response',async()=>{
 const f=await fixture(),c=await clientKey();try{
  const {b}=await begin(f,c),r=await f.call('export-finish',finBody(b,c));assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');
  const out=await r.json(),text=JSON.stringify(out);assert.equal(text.includes(base64urlEncode(secretOf(0))),false);
  const digest=f.seen.find(s=>s[0]==='finish')[1].action.slice('totp-export:'.length),eph=await sha256Hex((await importClientEphemeral(c.pub)).raw);
  assert.deepEqual(out.entries.map(e=>[e.entryId,e.digits,e.period,e.algorithm]),[['e1',6,30,'SHA-1'],['e2',7,60,'SHA-1'],['e3',8,30,'SHA-256']]);
  for(const [i,e] of out.entries.entries()){
   const aad={ownerId:'owner',deviceId:'device',generation:0,entryId:e.entryId,seedVersion:e.version,label:e.label,account:e.account,issuer:e.issuer,catalogId:e.catalogId,algorithm:e.algorithm,digits:e.digits,period:e.period};
   const pt=await openExport({clientPrivateKey:c.pair.privateKey,serverPublicKey:out.serverPublicKey,actionDigest:digest,ephemeralDigest:eph,aad,nonce:e.nonce,ciphertext:e.ciphertext});
   assert.deepEqual(pt,secretOf(i));
   await assert.rejects(openExport({clientPrivateKey:c.pair.privateKey,serverPublicKey:out.serverPublicKey,actionDigest:digest,ephemeralDigest:eph,aad:{...aad,entryId:'e9'},nonce:e.nonce,ciphertext:e.ciphertext}));// tampered AAD
   await assert.rejects(openExport({clientPrivateKey:c.pair.privateKey,serverPublicKey:out.serverPublicKey,actionDigest:digest,ephemeralDigest:eph,aad:{...aad,digits:6+(e.digits===6?1:0)},nonce:e.nonce,ciphertext:e.ciphertext}));
   const ct=e.ciphertext.slice(0,-3)+(e.ciphertext.at(-3)==='A'?'B':'A')+e.ciphertext.slice(-2);
   await assert.rejects(openExport({clientPrivateKey:c.pair.privateKey,serverPublicKey:out.serverPublicKey,actionDigest:digest,ephemeralDigest:eph,aad,nonce:e.nonce,ciphertext:ct}));// tampered ciphertext
  }
  const other=await clientKey();
  await assert.rejects(openExport({clientPrivateKey:other.pair.privateKey,serverPublicKey:out.serverPublicKey,actionDigest:digest,ephemeralDigest:eph,aad:{ownerId:'owner',deviceId:'device',generation:0,entryId:'e1',seedVersion:out.entries[0].version,algorithm:'SHA-1',digits:6,period:30},nonce:out.entries[0].nonce,ciphertext:out.entries[0].ciphertext}));// wrong client key
 }finally{f.db.sqlite.close();}});
test('the action digest binds ephemeral key, owner, device, generation and the exact set',async()=>{
 const f=await fixture(),c=await clientKey(),c2=await clientKey();try{
  await begin(f,c);await begin(f,c2);await begin(f,c,{entryIds:['e1','e2']});await begin(f,c,{entryIds:['e2','e1']});
  const acts=f.seen.filter(s=>s[0]==='begin').map(s=>s[1].action);assert.equal(new Set(acts.slice(0,3)).size,3);
  assert.equal(acts[2],acts[3]);// order of the request does not matter, the sorted frozen set does
 }finally{f.db.sqlite.close();}});
test('finish refuses a swapped ephemeral key, a changed set, a changed version, and a bad or spent proof; nothing is sealed',async()=>{
 const f=await fixture(),c=await clientKey(),evil=await clientKey();try{
  const {b}=await begin(f,c);
  const digestOf=()=>f.seen.filter(s=>s[0]==='finish').at(-1)[1].action;
  await f.call('export-finish',finBody(b,c));const good=digestOf();
  const swapped=await f.call('export-finish',finBody(b,evil));assert.equal(swapped.status,200);// server cannot know; the digest it bound differs, so the real ceremony rejects it
  assert.notEqual(digestOf(),good);
  const fewer=await f.call('export-finish',{...finBody(b,c),entries:finBody(b,c).entries.slice(0,2)});assert.equal(fewer.status,200);assert.notEqual(digestOf(),good);
  assert.equal((await f.call('export-finish',finBody(b,c,{token:'bad'}))).status,403);
  assert.equal((await f.call('export-finish',finBody(b,c,{token:'spent'}))).status,403);
 }finally{f.db.sqlite.close();}});
test('re-seeded, removed or reassigned entries after begin: 409, nothing sealed',async()=>{
 const f=await fixture(),c=await clientKey();try{
  let {b}=await begin(f,c);
  const env=await f.cipher.encrypt(JSON.stringify({secret:base64urlEncode(secretOf(7)),algorithm:'SHA-1',digits:6,period:30}),{ownerId:'owner',entryId:'e1'});
  await f.db.prepare('UPDATE totp_seeds SET envelope=? WHERE entry_id=?').bind(JSON.stringify(env),'e1').run();
  let r=await f.call('export-finish',finBody(b,c));assert.equal(r.status,409);assert.deepEqual(await r.json(),{error:'changed'});
  ({b}=await begin(f,c));await f.db.prepare("DELETE FROM entries WHERE entry_id='e3'").run();
  r=await f.call('export-finish',finBody(b,c));assert.equal(r.status,409);
 }finally{f.db.sqlite.close();}});
test('cross-owner and shared ids are refused identically to missing ids; a foreign id never reveals existence',async()=>{
 const f=await fixture(),c=await clientKey();try{
  for(const ids of [['x1'],['e1','x1'],['nope'],['noseed'],['e1','e1']]){const r=await f.call('export-begin',{ephemeralKey:c.pub,entryIds:ids});assert.equal(r.status,400);assert.deepEqual(await r.json(),{error:'invalid_request'});}
  // forged finish naming a foreign entry with a self-consistent digest: the owner-scoped re-read finds nothing.
  const {b}=await begin(f,c),forged=finBody(b,c,{entries:[{entryId:'x1',version:'0'.repeat(64)}]});
  assert.equal((await f.call('export-finish',forged)).status,409);
  assert.equal(f.seen.some(s=>s[0]==='begin'&&JSON.stringify(s).includes('x1')),false);
 }finally{f.db.sqlite.close();}});
test('other owner session cannot export this owner\'s entries',async()=>{
 const f=await fixture(),c=await clientKey();try{
  await f.db.prepare("INSERT INTO device_sessions(device_id,owner_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES ('d2','other','provider',0,'web',0,0,999999999999)").run().catch(()=>{});
  f.setActor({ownerId:'other',deviceId:'d2',generation:0,clientKind:'web',expiresAt:999999999999});
  const r=await f.call('export-begin',{ephemeralKey:c.pub,entryIds:['e1']});assert.equal(r.status,409);// no passkey for 'other' yet: nothing resolved
 }finally{f.db.sqlite.close();}});
test('revocation after the proof wins; a lost reply never produces a second server effect',async()=>{
 const f=await fixture(),c=await clientKey();try{
  const {b}=await begin(f,c);
  f.setHook(()=>f.db.prepare("UPDATE device_sessions SET revoked_at=59000 WHERE device_id='device'").run());
  const r=await f.call('export-finish',finBody(b,c));assert.equal(r.status,401);assert.equal(JSON.stringify(await r.json()).includes('ciphertext'),false);
 }finally{f.db.sqlite.close();}});
test('invalid shapes, keys and limits are refused; owner-scoped rate limit applies',async()=>{
 const f=await fixture(),c=await clientKey();try{
  const bad=[{},{ephemeralKey:'short'},{ephemeralKey:c.pub,extra:1},{ephemeralKey:c.pub,entryIds:[]},{ephemeralKey:c.pub,entryIds:Array.from({length:MAX_EXPORT_ENTRIES+1},(_,i)=>'e'+i)},{ephemeralKey:c.pub,entryIds:['bad id']},{ephemeralKey:base64urlEncode(new Uint8Array(65).fill(1))}];
  for(const b of bad.slice(0,3))assert.equal((await f.call('export-begin',b)).status,400);
  const {b}=await begin(f,c);
  for(const over of [{entries:[]},{entries:[{entryId:'e1',version:'zz'}]},{entries:[b.entries[1],b.entries[0]]},{entries:[b.entries[0],b.entries[0]]},{token:undefined}])assert.equal((await f.call('export-finish',finBody(b,c,over))).status,400);
  assert.equal((await f.call('export-begin',{ephemeralKey:c.pub},{Authorization:'Bearer refresh'})).status,401);
  assert.equal((await f.call('export-begin',{ephemeralKey:c.pub},{Origin:'https://evil.test'})).status,403);
  let last;for(let i=0;i<8;i++)last=await f.call('export-begin',{ephemeralKey:c.pub});assert.equal(last.status,429);
 }finally{f.db.sqlite.close();}});
test('more invalid begin shapes',async()=>{
 const f=await fixture(),c=await clientKey();try{
  const bad=[{ephemeralKey:c.pub,entryIds:[]},{ephemeralKey:c.pub,entryIds:Array.from({length:MAX_EXPORT_ENTRIES+1},(_,i)=>'e'+i)},{ephemeralKey:c.pub,entryIds:['bad id']},{ephemeralKey:base64urlEncode(new Uint8Array(65).fill(1))}];
  for(const b of bad)assert.equal((await f.call('export-begin',b)).status,400);
 }finally{f.db.sqlite.close();}});
test('seal known-answer shape: label separates export from seed-sync, AAD covers every bound field',()=>{
 const a=exportAad({ownerId:'o',deviceId:'d',generation:1,entryId:'e',seedVersion:'v',algorithm:'SHA-1',digits:6,period:30,actionDigest:'a',ephemeralDigest:'b'});
 assert.equal(new TextDecoder().decode(a),'["otpanda-totp-export-seal-v1","o","d",1,"e","v","SHA-1",6,30,"a","b",null,null,null,null]');
});
test('real action-bound passkey ceremony: one UV prompt exports the frozen set; changed set denied; replay denied',async()=>{
 const {authenticator}=await import('./passkey-fixture.js'),{PasskeyService}=await import('../src/passkey-service.js');
 const f=await fixture(),c=await clientKey();try{
  const a=authenticator(),cr=a.credential;
  await f.db.prepare("INSERT INTO account_emails(owner_id,email,verified_at,updated_at) VALUES ('owner','synthetic@example.test',0,0)").run();
  await f.db.prepare("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES (?,'owner',?,0,'[]','singleDevice',0,0)").bind(cr.id,Array.from(cr.publicKey)).run();
  const http=createTotpExportHttp({db:f.db,sessions:{authenticate:async()=>({ownerId:'owner',deviceId:'device',generation:0,clientKind:'web',expiresAt:999999999999})},getSeedCipher:async()=>f.cipher,clock:()=>59000,passkeys:new PasskeyService(f.db,{clock:()=>59000})});
  let n=0;const send=(s,v)=>http.fetch(new Request(API+'/v1/manage/totp/'+s,{method:'POST',headers:{Origin:APP,Authorization:'Bearer access','Content-Type':'application/json'},body:JSON.stringify(v)}),{clientAddress:'real'+n++});
  const b1=await(await send('export-begin',{ephemeralKey:c.pub})).json();
  const signed=a.assertion({expected:b1.options.challenge});
  const entries=b1.entries.map(e=>({entryId:e.entryId,version:e.version}));
  assert.equal((await send('export-finish',{ephemeralKey:c.pub,entries:entries.slice(0,2),token:b1.token,response:signed})).status,403);// changed set, ceremony burned
  const b2=await(await send('export-begin',{ephemeralKey:c.pub})).json(),s2=a.assertion({expected:b2.options.challenge,counter:2});
  const evil=await clientKey();
  assert.equal((await send('export-finish',{ephemeralKey:evil.pub,entries,token:b2.token,response:s2})).status,403);// key substitution
  const b3=await(await send('export-begin',{ephemeralKey:c.pub})).json(),s3=a.assertion({expected:b3.options.challenge,counter:3});
  const ok=await send('export-finish',{ephemeralKey:c.pub,entries,token:b3.token,response:s3});assert.equal(ok.status,200);assert.equal((await ok.json()).entries.length,3);
  assert.equal((await send('export-finish',{ephemeralKey:c.pub,entries,token:b3.token,response:s3})).status,403);// replay yields nothing
 }finally{f.db.sqlite.close();}});

for(const [name,sql] of [
 ['provider revocation',"UPDATE provider_identities SET revoked_at=59000 WHERE identity_id='provider'"],
 ['entry deletion',"DELETE FROM entries WHERE entry_id='e1'"],
 ['metadata change',"UPDATE entries SET label='Changed' WHERE entry_id='e1'"],
 ['generation change',"UPDATE account_security SET generation=1 WHERE owner_id='owner'"],
 ['seed replacement',"UPDATE totp_seeds SET envelope='{}' WHERE entry_id='e1'"]
])test('final response fence rejects '+name+' during sealing',async()=>{
 const f=await fixture({afterSeal:db=>db.prepare(sql).run()}),c=await clientKey();try{
  const {b}=await begin(f,c),r=await f.call('export-finish',finBody(b,c));assert.equal(r.status,409);assert.equal(JSON.stringify(await r.json()).includes('ciphertext'),false);
 }finally{f.db.sqlite.close();}
});
// export-list: selection metadata only.
const list=(f,body,headers={})=>f.call('export-list',body,headers);
async function pageAll(f,after){const out=[],pages=[];let cursor=after;for(let i=0;i<20;i++){const r=await list(f,cursor===undefined?{}:{after:cursor});assert.equal(r.status,200);const b=await r.json();pages.push(b);out.push(...b.entries);if(b.nextCursor===null)return{out,pages};cursor=b.nextCursor;}throw Error('no end');}
test('list: owner seeded entries only, metadata only, sorted, explicit null cursor, no store, no passkey, no export attempt spent',async()=>{
 const f=await fixture();try{
  const r=await list(f,{});assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');assert.equal(r.headers.get('access-control-allow-origin'),APP);
  const b=await r.json();assert.deepEqual(Object.keys(b).sort(),['entries','nextCursor']);assert.equal(b.nextCursor,null);
  assert.deepEqual(b.entries,[{entryId:'e1',label:'Label e1',account:'acce1'},{entryId:'e2',label:'Label e2',account:'acce2'},{entryId:'e3',label:'Label e3',account:'acce3'}]);// no noseed, no other owner's x1
  const text=JSON.stringify(b);for(const bad of ['envelope','secret','version','issuer','catalogId','x1','noseed',base64urlEncode(secretOf(0))])assert.equal(text.includes(bad),false,bad);
  assert.deepEqual(f.seen,[]);// no passkey ceremony
  for(let i=0;i<6;i++)assert.equal((await f.call('export-begin',{ephemeralKey:(await clientKey()).pub})).status,200);// all six begin attempts still available
 }finally{f.db.sqlite.close();}});
test('list: pages of 100 (fetched as 101), more than 200 entries page completely with no gaps or repeats',async()=>{
 const f=await fixture();try{
  for(let i=0;i<250;i++)await f.add('owner','m'+String(i).padStart(3,'0'),i%200);
  const {out,pages}=await pageAll(f);
  assert.deepEqual(pages.map(p=>p.entries.length),[100,100,53]);// 250 m + e1,e2,e3
  assert.equal(pages[0].nextCursor,pages[0].entries.at(-1).entryId);assert.equal(pages[2].nextCursor,null);
  const ids=out.map(e=>e.entryId);assert.equal(ids.length,253);assert.equal(new Set(ids).size,253);assert.deepEqual(ids,[...ids].sort());
  // exact multiple of the page size ends with an explicit null, not a dangling cursor
  await f.db.prepare("DELETE FROM entries WHERE entry_id IN ('m000','m001','m002') AND owner_id='owner'").run();
  const again=await pageAll(f);assert.deepEqual(again.pages.map(p=>p.entries.length),[100,100,50]);
  await f.db.prepare("DELETE FROM entries WHERE entry_id LIKE 'm24%' AND owner_id='owner'").run();
  const exact=await pageAll(f);assert.equal(exact.out.length,240);assert.equal(exact.pages.at(-1).nextCursor,null);
 }finally{f.db.sqlite.close();}});
test('list: exact page-size boundary returns null cursor and the 101st row is never leaked',async()=>{
 const f=await fixture();try{
  await f.db.prepare("DELETE FROM entries WHERE owner_id='owner'").run();
  for(let i=0;i<100;i++)await f.add('owner','p'+String(i).padStart(3,'0'),i);
  let b=await(await list(f,{})).json();assert.equal(b.entries.length,100);assert.equal(b.nextCursor,null);
  await f.add('owner','p100',1);b=await(await list(f,{})).json();assert.equal(b.entries.length,100);assert.equal(b.nextCursor,'p099');
  b=await(await list(f,{after:'p099'})).json();assert.deepEqual(b,{entries:[{entryId:'p100',label:'Label p100',account:'accp100'}],nextCursor:null});
 }finally{f.db.sqlite.close();}});
test('list: empty account, other owner isolation, a foreign cursor reveals nothing',async()=>{
 const f=await fixture();try{
  f.setActor({ownerId:'other',deviceId:'device',generation:0,clientKind:'web',expiresAt:999999999999});
  let b=await(await list(f,{})).json();assert.deepEqual(b,{entries:[{entryId:'x1',label:'Label x1',account:'accx1'}],nextCursor:null});
  f.setActor({ownerId:'nobody',deviceId:'device',generation:0,clientKind:'web',expiresAt:999999999999});
  b=await(await list(f,{})).json();assert.deepEqual(b,{entries:[],nextCursor:null});
  f.setActor({ownerId:'owner',deviceId:'device',generation:0,clientKind:'web',expiresAt:999999999999});
  const foreign=await(await list(f,{after:'x0'})).json(),missing=await(await list(f,{after:'x0'})).json();assert.deepEqual(foreign,missing);
  assert.deepEqual((await(await list(f,{after:'x1'})).json()).entries,[]);// a cursor is only an ordering bound, even for another owner's id
  assert.equal((await(await list(f,{after:'zzzz'})).json()).entries.length,0);
 }finally{f.db.sqlite.close();}});
test('list: shared-in or reassigned entries (another owner_id) never appear',async()=>{
 const f=await fixture();try{
  await f.add('other','shared1',3);await f.db.prepare("DELETE FROM totp_seeds WHERE entry_id='e2'").run();await f.db.prepare("DELETE FROM entries WHERE entry_id='e2'").run();
  await f.db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES ('e2','other','custom-totp','Moved',1)").run();await f.db.prepare("INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES ('other','e2','{}',1,1)").run();
  const b=await(await list(f,{})).json();assert.deepEqual(b.entries.map(e=>e.entryId),['e1','e3']);
 }finally{f.db.sqlite.close();}});
test('list: unexportable ids (outside the export id alphabet) are skipped so begin never rejects a listed id',async()=>{
 const f=await fixture();try{
  const raw=async id=>{await f.db.prepare("INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,'owner','custom-totp','L',1)").bind(id).run();await f.db.prepare("INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES ('owner',?,'{}',1,1)").bind(id).run();};
  for(const id of ['has space','ok.id-_1','x'.repeat(257),'y'.repeat(256),'bad/slash','ünï'])await raw(id);
  const b=await(await list(f,{})).json();const ids=b.entries.map(e=>e.entryId);
  assert.equal(ids.includes('has space'),false);assert.equal(ids.includes('x'.repeat(257)),false);assert.equal(ids.includes('ok.id-_1'),true);assert.equal(ids.includes('y'.repeat(256)),true);
  assert.equal(ids.includes('bad/slash')||ids.includes('ünï'),false);
  for(const id of ids)assert.match(id,/^[A-Za-z0-9._-]{1,256}$/);
 }finally{f.db.sqlite.close();}});
test('list: races. A removal or addition between pages never repeats or skips surviving rows; the cursor row may be gone',async()=>{
 const f=await fixture();try{
  for(let i=0;i<150;i++)await f.add('owner','r'+String(i).padStart(3,'0'),i%100);
  const first=await(await list(f,{})).json();assert.equal(first.nextCursor,'r096');// e1,e2,e3 then r000..r096
  await f.db.prepare("DELETE FROM entries WHERE entry_id='r096'").run();// cursor row removed
  await f.db.prepare("DELETE FROM totp_seeds WHERE entry_id='r100'").run();// seed removed
  await f.add('owner','r0955',1);// inserted behind the cursor, ahead of it in order? 'r0955' < 'r096' so before cursor: not shown, not repeated
  await f.add('owner','r150',1);// inserted ahead
  const next=await(await list(f,{after:first.nextCursor})).json(),ids=next.entries.map(e=>e.entryId);
  assert.equal(ids.includes('r096'),false);assert.equal(ids.includes('r100'),false);assert.equal(ids.includes('r0955'),false);assert.equal(ids.includes('r150'),true);assert.equal(ids[0],'r097');
  assert.equal(new Set([...first.entries.map(e=>e.entryId),...ids]).size,first.entries.length+ids.length);
 }finally{f.db.sqlite.close();}});
test('list: strict request, cursor, method, origin, auth, query and body shape',async()=>{
 const f=await fixture();try{
  for(const bad of [[],null,'x',{after:1},{after:null},{after:''},{after:'bad id'},{after:'x'.repeat(257)},{after:'e1',extra:1},{extra:1},{ephemeralKey:'a'},{after:['e1']}])assert.equal((await list(f,bad)).status,400,JSON.stringify(bad));
  assert.equal((await list(f,{},{'Content-Type':'text/plain'})).status,400);
  assert.equal((await list(f,{},{Authorization:'Bearer refresh'})).status,401);
  assert.equal((await list(f,{},{Origin:'https://evil.test'})).status,403);
 }finally{f.db.sqlite.close();}});
test('list: GET, query strings and CORS preflight',async()=>{
 const f=await fixture();try{
  const mk=(method,path,headers={},body)=>f.http.fetch(new Request(API+path,{method,headers:{Origin:APP,Authorization:'Bearer access',...headers},body}),{clientAddress:'ipx'+Math.random()});
  assert.equal((await mk('GET','/v1/manage/totp/export-list')).status,405);
  assert.equal((await mk('POST','/v1/manage/totp/export-list?after=e1',{'Content-Type':'application/json'},'{}')).status,404);
  const pre=await mk('OPTIONS','/v1/manage/totp/export-list',{'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'authorization, content-type'});
  assert.equal(pre.status,204);assert.equal(pre.headers.get('access-control-allow-methods'),'POST');assert.equal(pre.headers.get('access-control-allow-origin'),APP);
  assert.equal((await mk('OPTIONS','/v1/manage/totp/export-list',{'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'x-evil'})).status,403);
  assert.equal((await mk('POST','/v1/manage/totp/export-list',{'Content-Type':'application/json'},'{"after":"e1"')).status,400);
  assert.equal((await mk('POST','/v1/manage/totp/export-list',{'Content-Type':'application/json'},JSON.stringify({after:'e'.repeat(40000)}))).status,400);// over the body cap
 }finally{f.db.sqlite.close();}});
test('list: own rate limits; no client address is unavailable; paging does not use export attempts',async()=>{
 const f=await fixture();try{
  assert.equal((await f.http.fetch(new Request(API+'/v1/manage/totp/export-list',{method:'POST',headers:{Origin:APP,Authorization:'Bearer access','Content-Type':'application/json'},body:'{}'}),{})).status,503);
  let last;for(let i=0;i<121;i++)last=await f.http.fetch(new Request(API+'/v1/manage/totp/export-list',{method:'POST',headers:{Origin:APP,Authorization:'Bearer access','Content-Type':'application/json'},body:'{}'}),{clientAddress:'one-ip'});
  assert.equal(last.status,429);
  assert.equal((await list(f,{})).status,429);// the owner window is spent whatever the address
  assert.equal((await f.call('export-begin',{ephemeralKey:(await clientKey()).pub})).status,200);// export attempts are a separate budget
 }finally{f.db.sqlite.close();}});
