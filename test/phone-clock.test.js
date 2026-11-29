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
import {pkceChallenge} from '../src/browser-exchanges.js';
import {authenticator} from './passkey-fixture.js';
const NOW=1800000000000,ORIGIN='https://otpanda.github.io';
async function setup(){
 const db=database();
 db.sqlite.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run('owner',NOW);
 db.sqlite.prepare('INSERT INTO account_emails VALUES(?,?,?,?)').run('owner','owner@gmail.com',NOW,NOW);
 db.sqlite.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run('owner');
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('id-owner','owner','google','https://accounts.google.com','owner','owner@gmail.com',?)").run(NOW);
 const pass=authenticator();
 db.sqlite.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)').run(pass.credential.id,'owner',pass.credential.publicKey,0,'[]','singleDevice',0,NOW);
 const sessions=new DeviceSessionService(db,{clock:()=>NOW});
 const d=await sessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const service=new PhoneSigninService(db,{clock:()=>NOW,cipher:new CodeCipher({keys:new Map([['v1',key]]),activeKeyId:'v1'}),passkeys:new PasskeyService(db,{clock:()=>NOW})});
 const user={ownerId:'owner',deviceId:d.deviceId,generation:0};
 const http=createPhoneSigninHttp({service,db,origin:ORIGIN,resolveUser:async token=>token==='bearer-token'?user:null,clock:()=>NOW});
 const call=(path,init)=>http.fetch(new Request('https://worker'+path,init),{clientAddress:'1.2.3.4'});
 return {db,service,http,call,user,pass};
}
const post=(body,headers={})=>({method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)});
async function requestKey(){const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);delete jwk.key_ops;delete jwk.ext;return{pair,jwk};}
const sign=async(pair,purpose,requestId,at)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,requestId,at])))));
async function begun(x){const rk=await requestKey();const r=await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))}));return{rk,b:await r.json()};}
test('begin returns serverNow with an exact lifetime; time route is content-free and unauthenticated',async()=>{
 const x=await setup(),{b}=await begun(x);
 assert.equal(b.serverNow,NOW);assert.equal(b.expiresAt-b.serverNow,600000);
 const t=await x.call('/auth/phone-signin/time',post({}));assert.equal(t.status,200);assert.deepEqual(await t.json(),{serverNow:NOW});
});
test('server signature window is unchanged: a skewed raw phone clock fails, a server-time estimate passes',async()=>{
 const x=await setup(),{rk,b}=await begun(x);
 const status=async at=>(await x.call('/auth/phone-signin/status',post({request_id:b.requestId,at,signature:await sign(rk.pair,'status',b.requestId,at)}))).status;
 assert.equal(await status(NOW+1),401,'phone ahead by 1ms rejected');
 assert.equal(await status(NOW-121000),401,'phone behind more than 120s rejected');
 assert.equal(await status(NOW-3000),200,'behind 3s inside window');
 assert.equal(await status(NOW),200,'server-time estimate accepted');
});
test('HTTP time route ignores body and content-type (native adapter omits both for empty bodies)',async()=>{
 const x=await setup();
 const r=await x.call('/auth/phone-signin/time',{method:'POST'});assert.equal(r.status,200);assert.deepEqual(await r.json(),{serverNow:NOW});
});
test('time route has its own per-address limiter bucket: exhausting it never blocks begin/status',async()=>{
 const x=await setup();let last;
 for(let i=0;i<121;i++)last=await x.call('/auth/phone-signin/time',{method:'POST'});
 assert.equal(last.status,429);
 assert.equal((await begun(x)).b.serverNow,NOW);
});
test('time route refuses an oversized declared body',async()=>{
 const x=await setup();
 assert.equal((await x.call('/auth/phone-signin/time',{method:'POST',headers:{'content-length':'9000'},body:'x'})).status,400);
});
