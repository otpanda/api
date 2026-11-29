// HTTP-boundary adversarial tests for the phone sign-in contract: request-key
// signature auth with no cookies on requester routes, bearer-only scan/decide,
// the rendezvous-bound scan route, and claim settlement over the sealed outcome.
import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {PhoneSigninService,APPROVE_ACTION} from '../src/phone-signin.js';
import {createPhoneSigninHttp} from '../src/phone-signin-http.js';
import {PasskeyService} from '../src/passkey-service.js';
import {CodeCipher} from '../src/code-cipher.js';
import {base64urlEncode} from '../src/tokens.js';
import {pkceChallenge,BrowserExchangeService} from '../src/browser-exchanges.js';
import {AccessRenewal} from '../src/access-renewal.js';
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
async function decided(x){const{rk,b}=await scanned(x);const ch=await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},{authorization:'Bearer bearer-token'}));assert.equal(ch.status,200);const issued=await ch.json();assert.equal(issued.kind,'passkey');const proof={kind:'passkey',token:issued.token,response:x.pass.assertion({expected:issued.options.challenge,counter:(x.ctr=(x.ctr||0)+1)})};const r=await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,number:b.number,proof,deny:false},{authorization:'Bearer bearer-token'}));assert.equal((await r.json()).status,'approved');return{rk,b};}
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

import {REQUEST_TTL,EXCHANGE_TTL} from '../src/phone-signin.js';
import {cleanupIdentity} from '../src/identity-cleanup.js';
const sess=(x,dev)=>x.db.sqlite.prepare('SELECT revoked_at r FROM device_sessions WHERE device_id=?').get(dev);
const LATE=()=>NOW+REQUEST_TTL+EXCHANGE_TTL+1000;
test('never-redeemed delegated web session is revoked by the marker-based sweep, then freed in cleanup order',async()=>{
 T=NOW;const x=await setup(),{dev}=await claimed(x);
 T=NOW+REQUEST_TTL;await x.service.cleanup();assert.equal(sess(x,dev).r,null,'inside the exchange margin nothing is swept');
 T=LATE();await x.service.cleanup();assert.equal(sess(x,dev).r,T);
 assert.equal(count(x,'SELECT count(*) n FROM phone_signin_delegations'),1,'delegation still referenced this pass');
 await cleanupIdentity({db:x.db,clock:()=>T});assert.equal(count(x,'SELECT count(*) n FROM device_sessions WHERE device_id=?',dev),0,'revoked session deleted by identity cleanup');
 assert.deepEqual((await x.service.cleanup()).slice(0,2),[0,1],'delegation freed on the following phone pass');
 assert.equal(count(x,'SELECT count(*) n FROM phone_signin_delegations'),0);
});
test('a redeemed session is NEVER swept, even when its handle and outcome rows are gone',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier,dev}=await claimed(x),k=await renewalKey();
 await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});
 x.db.sqlite.prepare('DELETE FROM device_access_handles').run();x.db.sqlite.prepare('DELETE FROM phone_exchange_outcomes').run();x.db.sqlite.prepare('DELETE FROM access_lineages').run();
 T=LATE()+30*86400000;await x.service.cleanup();assert.equal(sess(x,dev).r,null,'absence of rows proves nothing; the marker does');
});
test('a live exchange blocks the sweep; sweep and redeem are mutually exclusive in both orders',async()=>{
 {T=NOW;const x=await setup(),{dev}=await claimed(x);
  // force a still-live exchange past the margin (v1 lifetimes are shorter; this proves the guard)
  x.db.sqlite.prepare('UPDATE browser_exchanges SET expires_at=?').run(LATE()+60000);
  T=LATE();await x.service.cleanup();assert.equal(sess(x,dev).r,null);}
 {// redeem first: sweep must skip
  T=NOW;const x=await setup(),{ex,code,verifier,dev}=await claimed(x),k=await renewalKey();
  await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});T=LATE();
  await x.service.cleanup();assert.equal(sess(x,dev).r,null);}
});
test('a swept session can no longer redeem (redeem needs an unrevoked session)',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier,dev}=await claimed(x),k=await renewalKey();
 x.db.sqlite.prepare('UPDATE browser_exchanges SET expires_at=?').run(LATE()+5000);
 x.db.sqlite.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=?').run(NOW,dev);
 T=NOW+1;assert.equal(await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000}),undefined);
 assert.equal(count(x,'SELECT count(*) n FROM access_lineages'),0);assert.equal(count(x,'SELECT count(*) n FROM phone_signin_delegations WHERE exchange_redeemed_at IS NOT NULL'),0);
});
test('sweep is bounded by limit and oldest-first, and ignores native sessions and non-delegated web sessions',async()=>{
 T=NOW;const x=await setup();
 const a=await claimed(x),b=await claimed(x);
 x.db.sqlite.prepare("UPDATE device_sessions SET client_kind='android' WHERE device_id=?").run(b.dev);
 T=LATE();
 await x.service.cleanup({limit:1});assert.equal(sess(x,a.dev).r,T);assert.equal(sess(x,b.dev).r,null,'native session untouched');
 assert.equal(sess(x,x.user.deviceId).r,null,'ordinary web session untouched');
 await x.service.cleanup({limit:1});assert.equal(sess(x,b.dev).r,null,'still untouched on a second pass');
});
