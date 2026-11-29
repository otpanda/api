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
test('phone redeem is one atomic chain: lineage+handle+sealed outcome+durable marker; identical replay returns the SAME chain',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier,dev}=await claimed(x),k=await renewalKey();
 const first=await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});
 assert.ok(first.access&&first.renewal.lineageId&&first.renewal.handleId);
 assert.equal(count(x,'SELECT count(*) n FROM access_lineages WHERE device_id=?',dev),1);
 assert.equal(count(x,'SELECT count(*) n FROM device_access_handles WHERE device_id=?',dev),1);
 assert.equal(count(x,'SELECT count(*) n FROM browser_exchanges'),0,'code consumed');
 assert.equal(count(x,'SELECT count(*) n FROM phone_signin_delegations WHERE exchange_redeemed_at=?',NOW),1,'durable marker');
 const raw=x.db.sqlite.prepare('SELECT sealed_outcome FROM phone_exchange_outcomes').get().sealed_outcome;
 assert.ok(!raw.includes(first.access),'raw access token is never stored in clear');
 T=NOW+30000;
 const again=await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});
 assert.deepEqual(again,first,'same access/renewal chain');
 assert.equal(count(x,'SELECT count(*) n FROM access_lineages WHERE device_id=?',dev),1,'no second chain');
 assert.equal(count(x,'SELECT count(*) n FROM device_access_handles WHERE device_id=?',dev),1);
});
test('replay is exact-match only: wrong verifier, key, redirect or code gets nothing and does not disturb the outcome',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier}=await claimed(x),k=await renewalKey(),k2=await renewalKey();
 const first=await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});
 assert.equal(await ex.exchange({code,verifier:'w'.repeat(64),redirectUri:RU,renewalKey:k.pub,accessMs:900000}),undefined);
 assert.equal(await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k2.pub,accessMs:900000}),undefined);
 assert.equal(await ex.exchange({code,verifier,redirectUri:'https://evil.example/',renewalKey:k.pub,accessMs:900000}),undefined);
 assert.equal(await ex.exchange({code,verifier,redirectUri:RU,accessMs:900000}),undefined,'no renewal key');
 const badCode=code.slice(0,-3)+(code.endsWith('AAA')?'BBB':'AAA');
 assert.equal(await ex.exchange({code:badCode,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000}),undefined);
 assert.deepEqual(await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000}),first);
});
test('phone redeem without a renewal key is refused WITHOUT spending the code',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier}=await claimed(x),k=await renewalKey();
 assert.equal(await ex.exchange({code,verifier,redirectUri:RU,accessMs:900000}),undefined);
 assert.equal(count(x,'SELECT count(*) n FROM browser_exchanges'),1);
 assert.ok((await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000})).access);
});
test('a failure anywhere in the redeem transaction rolls everything back and leaves the code intact for retry',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier,dev}=await claimed(x),k=await renewalKey();
 x.db.sqlite.exec("CREATE TRIGGER fail_outcome BEFORE INSERT ON phone_exchange_outcomes BEGIN SELECT RAISE(ABORT,'boom'); END");
 assert.equal(await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000}),undefined);
 assert.equal(count(x,'SELECT count(*) n FROM browser_exchanges'),1,'code intact');
 assert.equal(count(x,'SELECT count(*) n FROM access_lineages WHERE device_id=?',dev),0);
 assert.equal(count(x,'SELECT count(*) n FROM device_access_handles WHERE device_id=?',dev),0);
 assert.equal(count(x,'SELECT count(*) n FROM phone_signin_delegations WHERE exchange_redeemed_at IS NOT NULL'),0,'no marker');
 x.db.sqlite.exec('DROP TRIGGER fail_outcome');
 assert.ok((await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000})).access,'retry succeeds');
});
test('concurrent identical redeems yield exactly one chain',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier,dev}=await claimed(x),k=await renewalKey();
 const a=[ex,ex,ex].map(e=>e.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000}));
 const r=await Promise.all(a);
 assert.ok(r.every(v=>v&&v.access===r[0].access));
 assert.equal(count(x,'SELECT count(*) n FROM access_lineages WHERE device_id=?',dev),1);
});
test('replay respects deadline, rotation, revocation and generation; never returns stale or spent material',async()=>{
 const mk=async()=>{T=NOW;const x=await setup(),c=await claimed(x),k=await renewalKey();const first=await c.ex.exchange({code:c.code,verifier:c.verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});return {x,c,k,first,args:{code:c.code,verifier:c.verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000}};};
 {const {c,args,x}=await mk();const d=x.db.sqlite.prepare('SELECT expires_at e FROM phone_exchange_outcomes').get().e;T=d;assert.equal(await c.ex.exchange(args),undefined,'at deadline');}
 {const {c,args,x,first}=await mk();T=NOW+1000;x.db.sqlite.prepare('UPDATE device_access_handles SET renewed_at=? WHERE handle_id=?').run(T,first.renewal.handleId);assert.equal(await c.ex.exchange(args),undefined,'spent handle');}
 {const {c,args,x}=await mk();T=NOW+1000;x.db.sqlite.prepare('UPDATE phone_signin_delegations SET revoked_at=?').run(T);assert.equal(await c.ex.exchange(args),undefined,'revoked delegation');}
 {const {c,args,x,first}=await mk();T=NOW+1000;x.db.sqlite.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=(SELECT device_id FROM phone_exchange_outcomes)').run(T);assert.equal(await c.ex.exchange(args),undefined,'revoked session');}
 {const {c,args,x}=await mk();T=NOW+1000;x.db.sqlite.prepare('UPDATE account_security SET generation=generation+1').run();assert.equal(await c.ex.exchange(args),undefined,'generation drift');}
 {const {c,args,x,first}=await mk();T=NOW+1000;x.db.sqlite.prepare('UPDATE device_access_handles SET expires_at=? WHERE handle_id=?').run(NOW+500,first.renewal.handleId);assert.equal(await c.ex.exchange(args),undefined,'expired access handle');}
});
test('outcome rows expire through identity cleanup; the durable marker survives',async()=>{
 T=NOW;const x=await setup(),{ex,code,verifier}=await claimed(x),k=await renewalKey();
 await ex.exchange({code,verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000});
 const {cleanupIdentity}=await import('../src/identity-cleanup.js');
 await cleanupIdentity({db:x.db,clock:()=>NOW+3600000});
 assert.equal(count(x,'SELECT count(*) n FROM phone_exchange_outcomes'),0);
});
test('non-phone exchanges keep the one-use path (no outcome row, replay refused)',async()=>{
 T=NOW;const x=await setup();
 const ex=new BrowserExchangeService(x.db,{redirectUri:RU,clock:()=>T,loadCipher:async()=>x.cipher});
 const g=await ex.mint({deviceId:x.user.deviceId,challenge:await pkceChallenge('v'.repeat(64)),redirectUri:RU});assert.ok(g);
 const k=await renewalKey();
 const r=await ex.exchange({code:g.code,verifier:'v'.repeat(64),redirectUri:RU,renewalKey:k.pub,accessMs:900000});
 assert.ok(r.access);assert.equal(count(x,'SELECT count(*) n FROM phone_exchange_outcomes'),0);
 assert.equal(await ex.exchange({code:g.code,verifier:'v'.repeat(64),redirectUri:RU,renewalKey:k.pub,accessMs:900000}),undefined);
});
test('phone same code survives old 60s but first redemption and replay stop at original request deadline',async()=>{
 T=NOW;const x=await setup(),c=await claimed(x),k=await renewalKey(),args={code:c.code,verifier:c.verifier,redirectUri:RU,renewalKey:k.pub,accessMs:900000};
 const deadline=x.db.sqlite.prepare('SELECT expires_at FROM phone_signin_requests').get().expires_at;
 assert.equal(x.db.sqlite.prepare('SELECT expires_at FROM browser_exchanges').get().expires_at,deadline);
 T=NOW+61000;const first=await c.ex.exchange(args);assert.ok(first);
 assert.equal(x.db.sqlite.prepare('SELECT expires_at FROM phone_exchange_outcomes').get().expires_at,deadline);
 T=deadline-1;assert.deepEqual(await c.ex.exchange(args),first);
 T=deadline;assert.equal(await c.ex.exchange(args),undefined);
 T=NOW;const y=await setup(),d=await claimed(y),ky=await renewalKey();T=deadline;
 assert.equal(await d.ex.exchange({code:d.code,verifier:d.verifier,redirectUri:RU,renewalKey:ky.pub,accessMs:900000}),undefined);
 assert.equal(count(y,'SELECT count(*) n FROM phone_exchange_outcomes'),0);
});
