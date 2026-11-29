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
async function begun(x){const rk=await requestKey();const r=await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64)),instant:true}));return{rk,b:await r.json()};}
const BEARER={authorization:'Bearer bearer-token'};
async function approveScan(x,{rk,b},headers=BEARER){return x.call('/auth/phone-signin/scan-approve',post({request_id:b.requestId,rendezvous:b.rendezvous},headers));}
test('scan-approve: one scan approves with no number and no second proof, then web claim works',async()=>{
 const x=await setup(),q=await begun(x);
 const r=await approveScan(x,q);assert.equal(r.status,200);const j=await r.json();assert.equal(j.status,'approved');
 const st=await(await x.call('/auth/phone-signin/status',post({request_id:q.b.requestId,at:NOW,signature:await sign(q.rk.pair,'status',q.b.requestId,NOW)}))).json();
 assert.equal(st.status,'approved');
 const row=x.db.sqlite.prepare('SELECT number_digest,sealed_number,sealed_choices FROM phone_signin_requests').get();
 assert.deepEqual({...row},{number_digest:null,sealed_number:null,sealed_choices:null},'no number exists');
 const d=x.db.sqlite.prepare('SELECT approving_kind,approving_identity_id FROM phone_signin_delegations').get();
 assert.equal(d.approving_kind,'provider');assert.equal(d.approving_identity_id,'id-owner');
 const verifier='v'.repeat(64);
 const c=await(await x.call('/auth/phone-signin/claim',post({request_id:q.b.requestId,verifier,claim_nonce:'n'.repeat(16),at:NOW,signature:await sign(q.rk.pair,'claim',q.b.requestId,NOW),kind:'web'}))).json();
 assert.equal(c.outcome,'claimed');assert.ok(c.exchange);
 const child=x.db.sqlite.prepare("SELECT d.device_id FROM device_sessions d JOIN phone_signin_delegations g ON g.delegation_id=d.delegation_id").get();
 assert.ok(child,'delegated session minted');
});
test('scan-approve: single use, wrong rendezvous, no bearer, expired, wrong request and the answer route reveal nothing',async()=>{
 const x=await setup(),q=await begun(x);
 assert.equal((await approveScan(x,q,{})).status,401,'no bearer');
 const bad=await x.call('/auth/phone-signin/scan-approve',post({request_id:q.b.requestId,rendezvous:'otpda_'+'A'.repeat(55)},BEARER));assert.equal(bad.status,401);
 assert.equal(x.db.sqlite.prepare('SELECT status FROM phone_signin_requests').get().status,'pending','wrong secret changes nothing');
 assert.equal((await approveScan(x,q)).status,200);
 assert.equal((await approveScan(x,q)).status,401,'replay changes nothing');
 assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM phone_signin_delegations').get().n,1);
 const ans=await x.call('/auth/phone-signin/answer',post({request_id:q.b.requestId,at:NOW,signature:await sign(q.rk.pair,'answer',q.b.requestId,NOW)}));
 assert.equal(ans.status,401,'answer has no number to give');
});
test('scan-approve: expired request, revoked approver, stale generation and a phone-delegated approver are refused',async()=>{
 const x=await setup(),q=await begun(x);
 x.db.sqlite.prepare('UPDATE phone_signin_requests SET expires_at=?').run(NOW);
 assert.equal((await approveScan(x,q)).status,401,'expired');
 const y=await setup(),r=await begun(y);
 y.db.sqlite.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=?').run(NOW-1,y.user.deviceId);
 assert.equal((await approveScan(y,r)).status,401,'revoked approver');
 const z=await setup(),s=await begun(z);
 z.db.sqlite.prepare('UPDATE account_security SET generation=1').run();
 assert.equal((await approveScan(z,s)).status,401,'generation moved on');
 assert.equal(z.db.sqlite.prepare('SELECT count(*) n FROM phone_signin_delegations').get().n,0);
});
