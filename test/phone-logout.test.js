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
import {createBrowserSessionHttp,PHONE_LOGOUT_PATH} from '../src/browser-session-http.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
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

async function http(f,sessions){return createBrowserSessionHttp({sessions,exchanges:{},renewals:f.renewals,db:f.x.db,clock:()=>T});}
const call=(h,init={},path=PHONE_LOGOUT_PATH,ip='7.7.7.7')=>h.fetch(new Request(API+path,{method:'POST',headers:{Origin:APP,...(init.headers??{})},body:init.body}),{clientAddress:ip});
const revokedAt=(f,id)=>f.x.db.sqlite.prepare('SELECT revoked_at r FROM device_sessions WHERE device_id=?').get(id).r;
async function env(){
 const f=await phoneLineage();const sessions=new DeviceSessionService(f.x.db,{clock:()=>T});
 const web=await sessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:T},clientKind:'web'});
 return {f,sessions,web,h:await http(f,sessions)};
}
test('phone-delegated self logout: 204, revokes ONLY the bearer device (and its seed key); everything on it dies; other sessions untouched',async()=>{
 const {f,sessions,web,h}=await env(),db=f.x.db.sqlite;T=NOW+1000;
 db.prepare("INSERT INTO seed_sync_keys(key_id,owner_id,install_id,public_jwk,public_key_digest,generation,created_at,last_device_id) VALUES('k1','owner','i1','{}','d1',0,?,?)").run(NOW,f.dev);
 db.prepare("INSERT INTO seed_sync_keys(key_id,owner_id,install_id,public_jwk,public_key_digest,generation,created_at,last_device_id) VALUES('k2','owner','i2','{}','d2',0,?,?)").run(NOW,web.deviceId);
 assert.ok(await sessions.authenticate(f.e.access));
 const r=await call(h,{headers:{Authorization:'Bearer '+f.e.access}});
 assert.equal(r.status,204);assert.equal(await r.text(),'');assert.equal(r.headers.get('access-control-allow-origin'),APP);assert.equal(r.headers.get('cache-control'),'no-store');
 assert.equal(revokedAt(f,f.dev),T);assert.equal(revokedAt(f,web.deviceId),null,'another session of the same owner is untouched');
 assert.equal(db.prepare("SELECT revoked_at r FROM seed_sync_keys WHERE key_id='k1'").get().r,T);assert.equal(db.prepare("SELECT revoked_reason r FROM seed_sync_keys WHERE key_id='k1'").get().r,'remote');
 assert.equal(db.prepare("SELECT revoked_at r FROM seed_sync_keys WHERE key_id='k2'").get().r,null);
 assert.equal(await sessions.authenticate(f.e.access),undefined,'the bearer is dead');
 const L=f.L,h0=f.e.renewal.handleId;
 assert.equal((await f.resume(h0)).status,'denied','resume and the stale-head hint are dead');
 assert.equal((await f.lost()).status,'denied','bearer renewal is dead');
 const again=await call(h,{headers:{Authorization:'Bearer '+f.e.access}});assert.equal(again.status,401,'repeat / already signed out');assert.deepEqual(await again.json(),{error:'invalid_grant'});
 assert.ok(await sessions.authenticate(web.access),'the other session still authenticates');
 db.close();});
test('not a phone session / not a valid bearer: the same generic 401, nothing revoked',async()=>{
 const {f,sessions,web,h}=await env(),db=f.x.db.sqlite;T=NOW+1000;
 const r1=await call(h,{headers:{Authorization:'Bearer '+web.access}});assert.equal(r1.status,401);assert.equal(revokedAt(f,web.deviceId),null,'cookie-flow web session is not logged out by this route');
 for(const auth of [undefined,'Bearer ','Bearer nope','Bearer otpda_'+'A'.repeat(55),'Basic abc']){const r=await call(h,{headers:auth?{Authorization:auth}:{}});assert.equal(r.status,401,String(auth));assert.deepEqual(await r.json(),{error:'invalid_grant'});}
 assert.equal(revokedAt(f,f.dev),null);
 f.x.db.sqlite.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=?').run(T,f.dev);
 assert.equal((await call(h,{headers:{Authorization:'Bearer '+f.e.access}})).status,401,'already revoked');
 db.close();});
test('request shape: exact Origin, POST only, no query, no body, no content-type; OPTIONS allows only Authorization; rate limited per address',async()=>{
 const {f,h}=await env();T=NOW+1000;const A={Authorization:'Bearer '+f.e.access};
 assert.equal((await call(h,{headers:{...A,Origin:'https://evil.test'}})).status,403);
 assert.equal((await call(h,{headers:A,body:'x'})).status,400,'body refused');
 assert.equal((await call(h,{headers:{...A,'Content-Type':'application/json'},body:'{}'})).status,400);
 assert.equal((await h.fetch(new Request(API+PHONE_LOGOUT_PATH+'?a=1',{method:'POST',headers:{Origin:APP,...A}}),{clientAddress:'7.7.7.7'})).status,400,'query refused');
 assert.equal((await h.fetch(new Request(API+PHONE_LOGOUT_PATH,{method:'GET',headers:{Origin:APP,...A}}),{clientAddress:'7.7.7.7'})).status,405);
 assert.equal((await h.fetch(new Request(API+PHONE_LOGOUT_PATH,{method:'POST',headers:A}),{clientAddress:'7.7.7.7'})).status,403,'no Origin');
 const pre=await h.fetch(new Request(API+PHONE_LOGOUT_PATH,{method:'OPTIONS',headers:{Origin:APP,'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'authorization'}}),{clientAddress:'7.7.7.7'});
 assert.equal(pre.status,204);assert.equal(pre.headers.get('access-control-allow-methods'),'POST');assert.match(pre.headers.get('access-control-allow-headers'),/Authorization/);
 assert.equal((await h.fetch(new Request(API+PHONE_LOGOUT_PATH,{method:'OPTIONS',headers:{Origin:APP,'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'x-evil'}}),{clientAddress:'7.7.7.7'})).status,403);
 assert.equal(revokedAt(f,f.dev),null,'no malformed request revoked anything');
 let limited=0;for(let i=0;i<40;i++){if((await call(h,{headers:{Authorization:'Bearer nope'}},PHONE_LOGOUT_PATH,'8.8.8.8')).status===429)limited++;}assert.ok(limited>0,'per-address rate limit');
 f.x.db.sqlite.close();});
test('revoke vs in-flight renew/resume/bearer use: the revoked_at write wins atomically; nothing minted afterwards authenticates',async()=>{
 const {f,sessions,h}=await env();T=NOW+1000;const h0=f.e.renewal.handleId;
 const out=await Promise.all([call(h,{headers:{Authorization:'Bearer '+f.e.access}}),f.lost(),f.resume(h0),f.resume(h0)]);
 assert.equal(out[0].status,204);assert.equal(revokedAt(f,f.dev),T);
 for(const r of out.slice(1)){if(r.status==='renewed')assert.equal(await sessions.authenticate(r.access),undefined,'anything minted in the race is dead');}
 T=NOW+2000;assert.equal((await f.resume(f.x.db.sqlite.prepare('SELECT head_handle_id h FROM access_lineages').get().h)).status,'denied');
 assert.equal(f.x.db.sqlite.prepare("SELECT count(*) n FROM device_sessions WHERE device_id=? AND revoked_at IS NOT NULL").get(f.dev).n,1);
 f.x.db.sqlite.close();});
