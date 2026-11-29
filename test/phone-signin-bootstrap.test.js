// End-to-end bootstrap proof: phone-signin HTTP issuance -> decision -> claim,
// then redemption of the delivered browser exchange through the REAL
// BrowserExchangeService consumer and the REAL DeviceSessionService session
// resolver (the same classes the worker mounts), over the SQLite-backed D1
// adapter. No row inspection stands in for redemption here: the assertion is
// that the redeemed access token resolves to the delegated device session.
import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {PhoneSigninService} from '../src/phone-signin.js';
import {PasskeyService} from '../src/passkey-service.js';
import {CodeCipher} from '../src/code-cipher.js';
import {createPhoneSigninHttp} from '../src/phone-signin-http.js';
import {BrowserExchangeService,pkceChallenge} from '../src/browser-exchanges.js';
import {base64urlEncode,base64urlDecode} from '../src/tokens.js';
import {authenticator} from './passkey-fixture.js';
const NOW=1800000000000,ORIGIN='https://otpanda.github.io',CALLBACK='https://otpanda.github.io/app/';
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
 // The REAL session resolver the worker uses: no stubbed bearer mapping.
 const http=createPhoneSigninHttp({service,db,origin:ORIGIN,resolveUser:async token=>token?sessions.authenticate(token):null,clock:()=>NOW});
 const call=(path,init)=>http.fetch(new Request('https://worker'+path,init),{clientAddress:'1.2.3.4'});
 const exchanges=new BrowserExchangeService(db,{redirectUri:CALLBACK,clock:()=>NOW});
 return {db,service,sessions,http,call,pass,approver:d,exchanges};
}
const post=(body,headers={})=>({method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)});
async function requestKey(){const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);delete jwk.key_ops;delete jwk.ext;return{pair,jwk};}
const sign=async(pair,purpose,requestId,at)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,requestId,at])))));
const bearer=x=>({authorization:'Bearer '+x.approver.access});
async function approvedWebClaim(x,verifier){
 const rk=await requestKey();
 const b=await(await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge(verifier)}))).json();
 const sc=await(await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},bearer(x)))).json();
 assert.equal(sc.status,'bound');assert.equal(new Set(sc.choices).size,3);
 b.number=(await(await x.call('/auth/phone-signin/answer',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)}))).json()).number;
 assert.ok(sc.choices.includes(b.number));
 const ch=await(await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},bearer(x)))).json();
 const proof={kind:'passkey',token:ch.token,response:x.pass.assertion({expected:ch.options.challenge})};
 assert.equal((await(await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,number:b.number,proof,deny:false},bearer(x)))).json()).status,'approved');
 const claim=await(await x.call('/auth/phone-signin/claim',post({request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'web'}))).json();
 assert.equal(claim.outcome,'claimed');assert.ok(claim.exchange);
 return{rk,b,claim};
}
test('the claimed web exchange redeems through the real consumer into a resolvable delegated session',async()=>{
 const x=await setup(),verifier='v'.repeat(64);
 const{claim}=await approvedWebClaim(x,verifier);
 // A wrong verifier cannot consume the code; the legitimate retry still redeems.
 assert.equal(await x.exchanges.exchange({code:claim.exchange,verifier:'w'.repeat(64),redirectUri:CALLBACK}),undefined,'wrong PKCE refuses without consuming');
 const redeemed=await x.exchanges.exchange({code:claim.exchange,verifier,redirectUri:CALLBACK});
 assert.ok(redeemed?.access,'real consumer redeems the delegated exchange');
 // The minted access resolves through the REAL session resolver to the delegated device.
 const who=await x.sessions.authenticate(redeemed.access);
 assert.equal(who?.ownerId,'owner');assert.equal(who?.deviceId,claim.deviceId);assert.equal(who?.clientKind,'web');
 assert.equal(await x.exchanges.exchange({code:claim.exchange,verifier,redirectUri:CALLBACK}),undefined,'a consumed code never redeems twice');
});
test('redemption with a fresh renewal key establishes the first-party renewal lineage',async()=>{
 const x=await setup(),verifier='q'.repeat(64);
 const{claim}=await approvedWebClaim(x,verifier);
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);
 const renewalKey=base64urlEncode(Uint8Array.from([4,...base64urlDecode(jwk.x,32),...base64urlDecode(jwk.y,32)]));
 const redeemed=await x.exchanges.exchange({code:claim.exchange,verifier,redirectUri:CALLBACK,renewalKey});
 assert.ok(redeemed?.renewal?.lineageId&&redeemed?.renewal?.handleId,'first-party renewal lineage is established');
 assert.equal(x.db.sqlite.prepare('SELECT count(*) c FROM access_lineages WHERE device_id=?').get(claim.deviceId).c,1);
 const who=await x.sessions.authenticate(redeemed.access);
 assert.equal(who?.deviceId,claim.deviceId,'renewal access resolves to the delegated device');
});
