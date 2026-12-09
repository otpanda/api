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
async function scanned(x){const{rk,b}=await begun(x);const r=await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}));assert.equal(r.status,200);const sc=await r.json();assert.equal(sc.status,'bound');assert.equal(new Set(sc.choices).size,3);const ans=await x.call('/auth/phone-signin/answer',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)}));b.number=(await ans.json()).number;assert.ok(sc.choices.includes(b.number),'the shuffled set carries the correct number');return{rk,b};}
async function decided(x){const{rk,b}=await scanned(x);const ch=await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},{authorization:'Bearer bearer-token'}));assert.equal(ch.status,200);const issued=await ch.json();assert.equal(issued.kind,'passkey');const proof={kind:'passkey',token:issued.token,response:x.pass.assertion({expected:issued.options.challenge})};const r=await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,number:b.number,proof,deny:false},{authorization:'Bearer bearer-token'}));assert.equal((await r.json()).status,'approved');return{rk,b};}
test('challenge is bearer-only, bound-approver only, and stops after decision',async()=>{
 const x=await setup(),{rk,b}=await begun(x);
 assert.equal((await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId}))).status,401,'no bearer, no challenge');
 assert.equal((await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},{authorization:'Bearer bearer-token'}))).status,401,'unbound request issues nothing');
 assert.equal((await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId,extra:1},{authorization:'Bearer bearer-token'}))).status,400,'unknown keys are rejected by the shape');
 const r=await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}));
 assert.equal(r.status,200);assert.equal(new Set((await r.json()).choices).size,3);
 const ans=await x.call('/auth/phone-signin/answer',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)}));b.number=(await ans.json()).number;
 const ch=await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},{authorization:'Bearer bearer-token'}));
 assert.equal(ch.status,200);const issued=await ch.json();assert.equal(issued.kind,'passkey');assert.ok(issued.token&&issued.options);
 const proof={kind:'passkey',token:issued.token,response:x.pass.assertion({expected:issued.options.challenge})};
 assert.equal((await(await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,number:b.number,proof,deny:false},{authorization:'Bearer bearer-token'}))).json()).status,'approved');
 assert.equal((await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},{authorization:'Bearer bearer-token'}))).status,401,'a decided request issues nothing');
});
test('requester routes authenticate by request-key signature alone: no cookies',async()=>{
 const x=await setup(),{rk,b}=await scanned(x);
 assert.ok(/^[0-9]{6}$/.test(b.number));assert.ok(b.rendezvous&&b.requestId);
 // status with a bad signature is refused; the valid signature needs no cookie
 assert.equal((await x.call('/auth/phone-signin/status',post({request_id:b.requestId,at:NOW,signature:'A'.repeat(86)}))).status,401);
 const ok=await x.call('/auth/phone-signin/status',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)}));
 assert.equal(ok.status,200);assert.equal((await ok.json()).status,'pending');
 const ans=await x.call('/auth/phone-signin/answer',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)}));
 assert.equal((await ans.json()).number,b.number,'reloaded requester recovers the number by signature alone');assert.ok(/^[0-9]{6}$/.test(b.number));
});
test('scan is bearer-only and consumes the rendezvous token',async()=>{
 const x=await setup(),{b}=await begun(x);
 assert.equal((await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous}))).status,401,'no bearer, no scan');
 assert.equal((await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:'otpda_'+'x'.repeat(43)},{authorization:'Bearer bearer-token'}))).status,401,'wrong token, no bind');
 assert.equal((await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}))).status,200);
 assert.equal((await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}))).status,401,'consumed token never rebinds');
});
test('decide is bearer-only and a bound approver decides',async()=>{
 const x=await setup(),{b}=await begun(x);
 assert.equal((await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,deny:true,number:null,proof:null}))).status,401,'no bearer, no decision');
 assert.equal((await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,deny:true,number:null,proof:null},{authorization:'Bearer bearer-token'}))).status,401,'unbound request refuses every decision');
 const r=await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}));
 assert.equal(r.status,200);
 const d=await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,deny:true,number:null,proof:null},{authorization:'Bearer bearer-token'}));
 assert.deepEqual(await d.json(),{status:'denied'});
});
test('web claim returns a one-use browser exchange; identical retry returns the identical sealed outcome; drift is unavailable',async()=>{
 const x=await setup(),{rk,b}=await decided(x),verifier='v'.repeat(64);
 const sig=await sign(rk.pair,'claim',b.requestId,NOW);
 const body=nonce=>({request_id:b.requestId,verifier,claim_nonce:nonce,at:NOW,signature:sig,kind:'web'});
 const first=await x.call('/auth/phone-signin/claim',post(body('n'.repeat(16))));
 assert.equal(first.status,200);
 const c=await first.json();
 assert.equal(c.outcome,'claimed');assert.ok(c.exchange);assert.equal(c.access,undefined);
 assert.ok(!first.headers.get('set-cookie'),'no cookie is set by claim');
 const retry=await x.call('/auth/phone-signin/claim',post(body('n'.repeat(16))));
 const r=await retry.json();
 assert.equal(r.outcome,'existing');assert.equal(r.grantState,'delivered');assert.equal(r.exchange,c.exchange);
 assert.equal((await x.call('/auth/phone-signin/claim',post(body('m'.repeat(16))))).status,401,'changed nonce refused');
 x.db.sqlite.prepare('DELETE FROM browser_exchanges').run();
 assert.equal((await (await x.call('/auth/phone-signin/claim',post(body('n'.repeat(16))))).json()).grantState,'unavailable','consumed exchange is unavailable at read');
});
test('native claim POST returns the native outcome with no cookie involved',async()=>{
 const x=await setup(),{rk,b}=await decided(x),verifier='v'.repeat(64);
 const r=await x.call('/auth/phone-signin/claim',post({request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'android'}));
 assert.equal(r.status,200);
 const body=await r.json();
 assert.equal(body.outcome,'claimed');assert.equal(body.kind,'android');assert.ok(body.access);
 assert.ok(!r.headers.get('set-cookie'),'native claim sets no cookie');
});

test('pending is bearer-only and returns content-free hints for the bound approver',async()=>{
 const x=await setup(),{b}=await scanned(x);
 assert.equal((await x.call('/auth/phone-signin/pending',post({}))).status,401,'no bearer, no pending list');
 assert.equal((await x.call('/auth/phone-signin/pending',post({extra:1},{authorization:'Bearer bearer-token'}))).status,400,'unknown keys are rejected by the shape');
 const r=await x.call('/auth/phone-signin/pending',post({},{authorization:'Bearer bearer-token'}));
 assert.equal(r.status,200);
 const body=await r.json();
 assert.equal(body.requests.length,1);
 assert.deepEqual(Object.keys(body.requests[0]).sort(),['boundAt','expiresAt','requestId']);
 assert.equal(body.requests[0].requestId,b.requestId);
});

test('wait socket: signed ticket mint then one-use upgrade through the wired connect',async()=>{
 const calls=[];
 const x=await setup();
 x.http=undefined; // rebuild with a wired connect
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const http=createPhoneSigninHttp({service:x.service,db:x.db,origin:ORIGIN,resolveUser:async token=>token==='bearer-token'?x.user:null,connect:async(info,request)=>{calls.push(info);return new Response(JSON.stringify({connected:info.requestId}),{status:200});},clock:()=>NOW});
 const call=(path,init)=>http.fetch(new Request('https://worker'+path,init),{clientAddress:'1.2.3.4'});
 const rk=await requestKey(),b=await(await call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))}))).json();
 // mint is request-key signed only
 assert.equal((await call('/auth/phone-signin/wait-ticket',post({request_id:b.requestId,at:NOW,signature:'A'.repeat(86)}))).status,401,'bad signature mints nothing');
 assert.equal((await call('/auth/phone-signin/wait-ticket',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'ticket',b.requestId,NOW),extra:1}))).status,400,'unknown keys are rejected by the shape');
 const minted=await(await call('/auth/phone-signin/wait-ticket',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'ticket',b.requestId,NOW)}))).json();
 assert.ok(minted.ticket&&minted.closeAt&&minted.serverTime===NOW);
 const upgrade=ticket=>({method:'GET',headers:{upgrade:'websocket','sec-websocket-protocol':'otpanda.v1, '+ticket}});
 // upgrade: one use, exact subprotocol, ticket never in the URL
 assert.equal((await call('/auth/phone-signin/wait?ticket='+minted.ticket,upgrade(minted.ticket))).status,404,'a ticket in the URL finds no route');
 assert.equal((await call('/auth/phone-signin/wait',{method:'GET',headers:{upgrade:'websocket','sec-websocket-protocol':'otpanda.v1, ps1.'+'x'.repeat(16)+'.'+'y'.repeat(43)}})).status,401,'a wrong secret redeems nothing');
 assert.equal((await call('/auth/phone-signin/wait',{method:'POST',headers:{upgrade:'websocket','sec-websocket-protocol':'otpanda.v1, '+minted.ticket}})).status,405,'no POST upgrade');
 const ok=await call('/auth/phone-signin/wait',upgrade(minted.ticket));
 assert.equal(ok.status,200);assert.deepEqual(calls,[{requestId:b.requestId,closeAt:minted.closeAt}]);
 assert.equal((await call('/auth/phone-signin/wait',upgrade(minted.ticket))).status,401,'a consumed ticket never reconnects');
});
test('claim stores the optional platform report with the session, for web and native, and refuses a malformed one before anything is spent',async()=>{
 const claim=async(kind,platform)=>{
  const x=await setup(),{rk,b}=await decided(x),verifier='v'.repeat(64);
  const r=await x.call('/auth/phone-signin/claim',post({request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind,...(platform===undefined?{}:{platform})}));
  const info=x.db.sqlite.prepare('SELECT browser,os,name FROM device_session_info').all().map(r=>({...r}));
  return {r,info,sessions:x.db.sqlite.prepare('SELECT count(*) n FROM device_sessions WHERE delegation_id IS NOT NULL').get().n,db:x.db};
 };
 let c=await claim('web',{browser:'firefox',os:'linux',name:null});
 assert.equal(c.r.status,200);assert.deepEqual(c.info,[{browser:'firefox',os:'linux',name:null}]);c.db.sqlite.close();
 c=await claim('android',{browser:null,os:'android',name:'Pixel 8'});
 assert.equal(c.r.status,200);assert.deepEqual(c.info,[{browser:null,os:'android',name:'Pixel 8'}]);c.db.sqlite.close();
 c=await claim('android');
 assert.equal(c.r.status,200);assert.deepEqual(c.info,[{browser:null,os:null,name:null}],'no report: the existing unknown row');c.db.sqlite.close();
 c=await claim('web');
 assert.equal(c.r.status,200);assert.deepEqual(c.info,[],'web without a report keeps the old behavior');c.db.sqlite.close();
 c=await claim('web',{browser:'chrome',os:'linux',name:'my laptop'});
 assert.equal(c.r.status,400);assert.equal(c.sessions,0,'malformed report spends nothing');c.db.sqlite.close();
});
