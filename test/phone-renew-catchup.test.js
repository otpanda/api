// Phone-delegated stale-head catch-up on the existing resume path: a valid lineage-key signature over a
// provided (stale) head learns the CURRENT head id only. Mints, moves and extends nothing. Non-phone is unchanged.
import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {PhoneSigninService,APPROVE_ACTION} from '../src/phone-signin.js';
import {createPhoneSigninHttp} from '../src/phone-signin-http.js';
import {PasskeyService} from '../src/passkey-service.js';
import {CodeCipher} from '../src/code-cipher.js';
import {base64urlEncode} from '../src/tokens.js';
import {pkceChallenge,BrowserExchangeService} from '../src/browser-exchanges.js';
import {AccessRenewal,resumeMessage,renewalMessage} from '../src/access-renewal.js';
import {authenticator} from './passkey-fixture.js';
let T=1800000000000;const NOW=1800000000000,ORIGIN='https://otpanda.github.io';
async function setup(){
 const db=database();
 db.sqlite.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run('owner',NOW);
 db.sqlite.prepare('INSERT INTO account_emails VALUES(?,?,?,?)').run('owner','owner@gmail.com',NOW,NOW);
 db.sqlite.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run('owner');
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('id-owner','owner','google','https://accounts.google.com','owner','owner@gmail.com',?)").run(NOW);
 const pass=authenticator();
 db.sqlite.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)').run(pass.credential.id,'owner',pass.credential.publicKey,0,'[]','singleDevice',0,NOW);
 const sessions=new DeviceSessionService(db,{clock:()=>T});
 const d=await sessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const cipher=new CodeCipher({keys:new Map([['v1',key]]),activeKeyId:'v1'});
 const service=new PhoneSigninService(db,{clock:()=>T,cipher,passkeys:new PasskeyService(db,{clock:()=>T})});
 const user={ownerId:'owner',deviceId:d.deviceId,generation:0};
 const http=createPhoneSigninHttp({service,db,origin:ORIGIN,resolveUser:async token=>token==='bearer-token'?user:null,clock:()=>T});
 const call=(path,init)=>http.fetch(new Request('https://worker'+path,init),{clientAddress:'1.2.3.4'});
 return {db,service,http,call,user,pass,cipher};
}
const post=(body,headers={})=>({method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)});
async function requestKey(){const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);delete jwk.key_ops;delete jwk.ext;return{pair,jwk};}
const sign=async(pair,purpose,requestId,at)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,requestId,at])))));
async function begun(x){const rk=await requestKey();const r=await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))}));return{rk,b:await r.json()};}
async function scanned(x){const{rk,b}=await begun(x);const r=await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}));assert.equal(r.status,200);const sc=await r.json();assert.equal(sc.status,'bound');assert.equal(new Set(sc.choices).size,3);const ans=await x.call('/auth/phone-signin/answer',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)}));b.number=(await ans.json()).number;assert.ok(sc.choices.includes(b.number),'the shuffled set carries the correct number');return{rk,b};}
async function decided(x){const{rk,b}=await scanned(x);const ch=await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},{authorization:'Bearer bearer-token'}));assert.equal(ch.status,200);const issued=await ch.json();assert.equal(issued.kind,'passkey');const proof={kind:'passkey',token:issued.token,response:x.pass.assertion({expected:issued.options.challenge})};const r=await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,number:b.number,proof,deny:false},{authorization:'Bearer bearer-token'}));assert.equal((await r.json()).status,'approved');return{rk,b};}
async function renewalKey(){const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);return {pair,pub:base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey)))};}
const RU='https://otpanda.github.io/app/';
async function claimed(x){
 const {rk,b}=await decided(x),verifier='v'.repeat(64);
 const body={request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'web'};
 const c=await (await x.call('/auth/phone-signin/claim',post(body))).json();assert.equal(c.outcome,'claimed');
 const ex=new BrowserExchangeService(x.db,{redirectUri:RU,clock:()=>T,loadCipher:async()=>x.cipher});
 return {ex,code:c.exchange,verifier,dev:c.deviceId};
}
const count=(x,sql,...a)=>x.db.sqlite.prepare(sql).get(...a).n;
import {createBrowserSessionHttp} from '../src/browser-session-http.js';
const API='https://otpanda-api.abrahammurciano.workers.dev';
const sigOf=async(k,msg)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.pair.privateKey,msg)));
async function phoneLineage(){
 T=NOW;const x=await setup(),{ex,code,verifier,dev}=await claimed(x),k=await renewalKey();
 const e=await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});
 const renewals=new AccessRenewal(x.db,{clock:()=>T});
 const L=e.renewal.lineageId;
 const resume=async(h,over={})=>{const expiresAt=over.expiresAt??T+30000;return renewals.resume({lineageId:L,handleId:h,expiresAt,signature:over.signature??await sigOf(over.key??k,resumeMessage({lineageId:L,handleId:h,expiresAt})),accessMs:900000});};
 // A lost-reply renewal: the server rotates h0 -> h1, the client never learns h1.
 const lost=async()=>{const expiresAt=T+30000;return renewals.renew({token:e.access,lineageId:L,expiresAt,signature:await sigOf(k,renewalMessage({lineageId:L,handleId:e.renewal.handleId,expiresAt})),accessMs:900000});};
 return {x,k,e,L,dev,renewals,resume,lost};
}
const snap=x=>JSON.stringify([x.db.sqlite.prepare('SELECT handle_id,renewed_at,renew_receipt,expires_at FROM device_access_handles ORDER BY handle_id').all(),x.db.sqlite.prepare('SELECT lineage_id,head_handle_id,last_renewed_at FROM access_lineages').all(),x.db.sqlite.prepare('SELECT revoked_at,expires_at,last_used_at FROM device_sessions ORDER BY device_id').all()]);
test('lost renew reply: stale resume gets ONLY the current head, mutates nothing; fresh resume on that head then rotates once',async()=>{
 const f=await phoneLineage(),h0=f.e.renewal.handleId;T=NOW+60000;
 const r1=await f.lost();assert.equal(r1.status,'renewed');const h1=r1.renewal.handleId;
 // the client lost r1: it only knows h0. Plain resume on h0 used to be 401; now: head hint, no side effects.
 T=NOW+3_600_000;const before=snap(f.x);
 const s=await f.resume(h0);assert.deepEqual(s,{status:'stale-head',handleId:h1});assert.equal(snap(f.x),before,'no handle, head, activity or expiry change');
 for(let i=0;i<5;i++)assert.deepEqual(await f.resume(h0),{status:'stale-head',handleId:h1});assert.equal(snap(f.x),before,'repeating / replaying the stale request mints nothing');
 const r2=await f.resume(h1);assert.equal(r2.status,'renewed');assert.notEqual(r2.renewal.handleId,h1);
 assert.equal(f.x.db.sqlite.prepare('SELECT head_handle_id h FROM access_lineages').get().h,r2.renewal.handleId);
 assert.deepEqual(await f.resume(h0),{status:'stale-head',handleId:r2.renewal.handleId},'older heads keep pointing at the CURRENT head');
 assert.equal((await f.resume(h1)).status,'stale-head','a spent head is never resumable again');
 f.x.db.sqlite.close();});
test('the signature binds the PROVIDED head, lineage, domain, freshness and the lineage key: anything else is the generic denial with no head',async()=>{
 const f=await phoneLineage(),h0=f.e.renewal.handleId;T=NOW+1000;const r1=await f.lost();assert.equal(r1.status,'renewed');T=NOW+2000;
 const other=await renewalKey();
 assert.equal((await f.resume(h0,{key:other})).status,'denied','other key');
 assert.equal((await f.resume(h0,{signature:await sigOf(f.k,renewalMessage({lineageId:f.L,handleId:h0,expiresAt:T+30000}))})).status,'denied','renew-domain signature');
 assert.equal((await f.resume(h0,{signature:await sigOf(f.k,resumeMessage({lineageId:f.L,handleId:'z'.repeat(16),expiresAt:T+30000}))})).status,'denied','signature over a different head than provided');
 assert.equal((await f.resume(h0,{signature:await sigOf(f.k,resumeMessage({lineageId:'q'.repeat(16),handleId:h0,expiresAt:T+30000}))})).status,'denied','other lineage');
 assert.equal((await f.resume(h0,{expiresAt:T-1})).status,'denied','expired request');
 assert.equal((await f.resume(h0,{expiresAt:T+60001})).status,'denied','beyond skew');
 assert.equal((await f.resume(h0,{signature:'A'.repeat(86)})).status,'denied','bad signature');
 // an arbitrary provided id with a valid signature is the same stale case (the key is the authority); never a credential.
 assert.equal((await f.resume('z'.repeat(16))).status,'stale-head');
 f.x.db.sqlite.close();});
test('every active guard still applies: revoked device, generation bump, revoked delegation, revoked approving passkey, device expiry, lineage removal',async()=>{
 for(const kind of ['device','generation','delegation','credential','device-expiry','lineage-gone']){
  const f=await phoneLineage(),h0=f.e.renewal.handleId;T=NOW+1000;assert.equal((await f.lost()).status,'renewed');T=NOW+2000;
  assert.equal((await f.resume(h0)).status,'stale-head',kind+' control');
  const db=f.x.db.sqlite;
  if(kind==='device')db.prepare('UPDATE device_sessions SET revoked_at=?').run(T);
  if(kind==='generation')db.prepare('UPDATE account_security SET generation=generation+1').run();
  if(kind==='delegation')db.prepare('UPDATE phone_signin_delegations SET revoked_at=?').run(T);
  if(kind==='credential')db.prepare('UPDATE passkey_credentials SET revoked_at=?').run(T);
  if(kind==='device-expiry')T=NOW+31*86400000;
  if(kind==='lineage-gone')db.prepare('DELETE FROM access_lineages').run();
  const r=await f.resume(h0);assert.deepEqual(r,{status:'denied'},kind);
  const cur=db.prepare('SELECT head_handle_id h FROM access_lineages').get()?.h;
  if(cur)assert.equal((await f.resume(cur)).status,'denied',kind+' current head also denied');
  db.close();}
});
test('concurrent stale + current resume: exactly one rotation, the loser is told the (new) head, never a second mint',async()=>{
 const f=await phoneLineage(),h0=f.e.renewal.handleId;T=NOW+1000;const h1=(await f.lost()).renewal.handleId;T=NOW+2000;
 const rs=await Promise.all([f.resume(h1),f.resume(h1),f.resume(h0),f.resume(h1)]);
 assert.equal(rs.filter(r=>r.status==='renewed').length,1);
 const head=f.x.db.sqlite.prepare('SELECT head_handle_id h FROM access_lineages').get().h;
 for(const r of rs)if(r.status!=='renewed')assert.ok(['stale-head','renewed-elsewhere'].includes(r.status));
 assert.equal(f.x.db.sqlite.prepare("SELECT count(*) n FROM device_access_handles WHERE renewed_at IS NULL AND lineage_id=?").get(f.L).n,1,'one unspent head in the lineage');
 assert.equal(rs.find(r=>r.status==='renewed').renewal.handleId,head);
 f.x.db.sqlite.close();});
test('over HTTP: 409 {error:renewed_elsewhere,handleId} exactly, no access or renewal field, same Origin/CORS/no-bearer/rate rules; bad signature stays 401',async()=>{
 const f=await phoneLineage(),h0=f.e.renewal.handleId;T=NOW+1000;const h1=(await f.lost()).renewal.handleId;T=NOW+2000;
 const http=createBrowserSessionHttp({sessions:new DeviceSessionService(f.x.db,{clock:()=>T}),exchanges:{},renewals:f.renewals,db:f.x.db,clock:()=>T});
 const post=async(body,headers={Origin:'https://otpanda.github.io'})=>http.fetch(new Request(API+'/auth/renew',{method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body)}),{clientAddress:'9.9.9.9'});
 const exp=T+30000,sig=await sigOf(f.k,resumeMessage({lineageId:f.L,handleId:h0,expiresAt:exp}));
 const r=await post({lineage_id:f.L,handle_id:h0,expires_at:exp,signature:sig});
 assert.equal(r.status,409);assert.deepEqual(await r.json(),{error:'renewed_elsewhere',handleId:h1});
 assert.equal(r.headers.get('access-control-allow-origin'),'https://otpanda.github.io');
 assert.equal((await post({lineage_id:f.L,handle_id:h0,expires_at:exp,signature:'A'.repeat(86)})).status,401);
 assert.equal((await post({lineage_id:f.L,handle_id:h0,expires_at:exp,signature:sig},{Origin:'https://evil.test'})).status,403);
 assert.equal((await post({lineage_id:f.L,handle_id:h0,expires_at:exp,signature:sig},{Origin:'https://otpanda.github.io',Authorization:'Bearer x'})).status,400,'bearer on resume refused');
 const ok=await post({lineage_id:f.L,handle_id:h1,expires_at:exp,signature:await sigOf(f.k,resumeMessage({lineageId:f.L,handleId:h1,expiresAt:exp}))});
 assert.equal(ok.status,200);const body=await ok.json();assert.ok(body.access&&body.renewal.handleId);
 f.x.db.sqlite.close();});
