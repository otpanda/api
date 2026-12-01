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
import {createRealtimeHttp} from '../src/realtime-http.js';
import {drainOutbox} from '../src/realtime-outbox.js';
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
const bearerOf=a=>({authorization:'Bearer '+a.access});
async function instantClaim(x,approver,verifier){
 const rk=await requestKey();
 const b=await(await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge(verifier),instant:true}))).json();
 const ap=await x.call('/auth/phone-signin/scan-approve',post({request_id:b.requestId,rendezvous:b.rendezvous},bearerOf(approver)));
 assert.equal(ap.status,200);assert.equal((await ap.json()).status,'approved');
 const claim=await(await x.call('/auth/phone-signin/claim',post({request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'web'}))).json();
 assert.equal(claim.outcome,'claimed');
 const redeemed=await x.exchanges.exchange({code:claim.exchange,verifier,redirectUri:CALLBACK});
 assert.ok(redeemed?.access);
 return{rk,b,claim,child:redeemed};
}
const passkeySession=(x,clientKind='web')=>x.sessions.issue({proof:{authMethod:'passkey',credentialId:x.pass.credential.id,ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind});
test('google-lineage approver: child is delegated provider lineage, survives approver logout, dies with the identity link and with a generation bump',async()=>{
 const x=await setup(),{child,claim}=await instantClaim(x,x.approver,'v'.repeat(64));
 const g=x.db.sqlite.prepare('SELECT approving_kind,approving_credential_id,approving_identity_id,generation FROM phone_signin_delegations').get();
 assert.deepEqual({...g},{approving_kind:'provider',approving_credential_id:null,approving_identity_id:'id-owner',generation:0});
 assert.equal((await x.sessions.authenticate(child.access))?.deviceId,claim.deviceId);
 assert.equal(await x.sessions.revoke({ownerId:'owner',deviceId:x.approver.deviceId}),true);
 assert.equal((await x.sessions.authenticate(child.access))?.deviceId,claim.deviceId,'signing out the scanning phone does not end the child');
 x.db.sqlite.prepare("UPDATE provider_identities SET revoked_at=? WHERE identity_id='id-owner'").run(NOW);
 assert.equal(await x.sessions.authenticate(child.access),undefined,'removing the verified link ends it, as for any session of that method');
 const y=await setup(),r=await instantClaim(y,y.approver,'w'.repeat(64));
 y.db.sqlite.prepare('UPDATE account_security SET generation=1').run();
 assert.equal(await y.sessions.authenticate(r.child.access),undefined,'sign out everywhere ends it');
});
test('passkey-lineage approver: delegation reuses the exact credential and its revocation ends the child',async()=>{
 const x=await setup(),a=await passkeySession(x),{child,claim}=await instantClaim(x,a,'p'.repeat(64));
 const g=x.db.sqlite.prepare('SELECT approving_kind,approving_credential_id,approving_identity_id FROM phone_signin_delegations').get();
 assert.deepEqual({...g},{approving_kind:'passkey',approving_credential_id:x.pass.credential.id,approving_identity_id:null});
 assert.equal((await x.sessions.authenticate(child.access))?.deviceId,claim.deviceId);
 x.db.sqlite.prepare('UPDATE passkey_credentials SET revoked_at=?').run(NOW);
 assert.equal(await x.sessions.authenticate(child.access),undefined);
});
test('a delegated child session can never approve another sign-in or mint any direct method',async()=>{
 const x=await setup(),{child}=await instantClaim(x,x.approver,'c'.repeat(64));
 const rk=await requestKey(),b=await(await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('d'.repeat(64)),instant:true}))).json();
 const r=await x.call('/auth/phone-signin/scan-approve',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer '+child.access}));
 assert.equal(r.status,401);
 assert.equal(x.db.sqlite.prepare("SELECT status FROM phone_signin_requests WHERE request_id=?").get(b.requestId).status,'pending');
 assert.equal(x.db.sqlite.prepare("SELECT count(*) n FROM device_sessions WHERE credential_id IS NOT NULL OR provider_identity_id IS NOT NULL").get().n,1,'only the original direct session exists');
});
test('mixed versions fail with update_required, never a ticket that cannot finish',async()=>{
 const x=await setup(),H=bearerOf(x.approver),rk=await requestKey();
 const legacy=await(await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('l'.repeat(64))}))).json();
 const inst=await(await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('i'.repeat(64)),instant:true}))).json();
 const bad=await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('j'.repeat(64)),instant:false}));assert.equal(bad.status,400);
 // new approver, old requester
 const a=await x.call('/auth/phone-signin/scan-approve',post({request_id:legacy.requestId,rendezvous:legacy.rendezvous},H));assert.equal(a.status,426);assert.equal((await a.json()).error,'update_required');
 // old approver, new requester
 const s=await x.call('/auth/phone-signin/scan',post({request_id:inst.requestId,rendezvous:inst.rendezvous},H));assert.equal(s.status,426);
 const d=await x.call('/auth/phone-signin/decide',post({request_id:inst.requestId,number:'123456',proof:null,deny:false},H));assert.equal(d.status,426);
 assert.equal(x.db.sqlite.prepare("SELECT count(*) n FROM phone_signin_requests WHERE status<>'pending' OR bound_owner_id IS NOT NULL").get().n,0,'nothing was bound or approved');
 // the legacy pair still completes its own way
 const ok=await x.call('/auth/phone-signin/scan',post({request_id:legacy.requestId,rendezvous:legacy.rendezvous},H));assert.equal(ok.status,200);
 // unauthenticated callers learn nothing about the mode
 assert.equal((await x.call('/auth/phone-signin/scan-approve',post({request_id:legacy.requestId,rendezvous:legacy.rendezvous}))).status,401);
});

const APP='https://otpanda.github.io',API='https://otpanda-api.abrahammurciano.workers.dev';
function realtime(x){
 const connects=[],http=createRealtimeHttp({db:x.db,sessions:x.sessions,limiter:{limit:async()=>({success:true})},clock:()=>NOW,connect:async(info)=>{connects.push(info);return new Response('ws',{status:200});}});
 const run=(path,init={})=>http.fetch(new Request(API+path,{...init,headers:{Origin:APP,...(init.headers??{})}}),{clientAddress:'t'});
 return{connects,mint:token=>run('/auth/realtime/ticket',{method:'POST',headers:{Authorization:'Bearer '+token}}),upgrade:t=>run('/auth/realtime',{method:'GET',headers:{Upgrade:'websocket','Sec-WebSocket-Protocol':'otpanda.v1, '+t}})};
}
test('real realtime hub: a child ticket connects, and revoking the verified provider link or passkey closes new tickets and unredeemed upgrades',async()=>{
 for(const lineage of ['provider','passkey']){
  const x=await setup(),approver=lineage==='passkey'?await passkeySession(x):x.approver,{child}=await instantClaim(x,approver,'r'.repeat(64)),rt=realtime(x);
  const ok=await rt.mint(child.access);assert.equal(ok.status,200,lineage+' mint');
  assert.equal((await rt.upgrade((await ok.json()).ticket)).status,200,'child connects');
  const pending=await(await rt.mint(child.access)).json();
  if(lineage==='passkey')x.db.sqlite.prepare('UPDATE passkey_credentials SET revoked_at=?').run(NOW);else x.db.sqlite.prepare("UPDATE provider_identities SET revoked_at=? WHERE identity_id='id-owner'").run(NOW);
  assert.equal((await rt.upgrade(pending.ticket)).status,401,lineage+': an outstanding ticket no longer upgrades');
  assert.equal((await rt.mint(child.access)).status,401,lineage+': no new ticket');
 }
});
test('real claim settlement reader: an approved request whose lineage is revoked before redemption yields no exchange or grant',async()=>{
 const x=await setup(),rk=await requestKey(),verifier='s'.repeat(64);
 const b=await(await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge(verifier),instant:true}))).json();
 assert.equal((await x.call('/auth/phone-signin/scan-approve',post({request_id:b.requestId,rendezvous:b.rendezvous},bearerOf(x.approver)))).status,200);
 const st=await(await x.call('/auth/phone-signin/status',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)}))).json();
 assert.equal(st.instant,true);
 x.db.sqlite.prepare("UPDATE provider_identities SET revoked_at=? WHERE identity_id='id-owner'").run(NOW);
 const claim=await(await x.call('/auth/phone-signin/claim',post({request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'web'}))).json();
 assert.ok(!claim.exchange&&!claim.access,'revoked lineage settles with no grant');
 assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM device_sessions WHERE delegation_id IS NOT NULL').get().n,0);
 const rq=x.db.sqlite.prepare('SELECT claimed_at,claim_nonce,sealed_grant FROM phone_signin_requests WHERE request_id=?').get(b.requestId);
 assert.deepEqual({...rq},{claimed_at:null,claim_nonce:null,sealed_grant:null},'the refused claim rolled back: claimed_at stays NULL');
 assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM browser_exchanges').get().n,0,'no exchange row');
 const again=await(await x.call('/auth/phone-signin/claim',post({request_id:b.requestId,verifier,claim_nonce:'m'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'web'}))).json();
 assert.ok(!again.exchange&&!again.access,'a second claim is still refused');
 assert.equal(x.db.sqlite.prepare('SELECT claimed_at FROM phone_signin_requests WHERE request_id=?').get(b.requestId).claimed_at,null);
});
test('status reports the request mode so a requester can recognise a legacy persisted request',async()=>{
 const x=await setup(),rk=await requestKey(),b=await(await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('t'.repeat(64))}))).json();
 const st=await(await x.call('/auth/phone-signin/status',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)}))).json();
 assert.equal(st.instant,false);
});

async function drained(x){const log=[];await drainOutbox({db:x.db,clock:()=>NOW,deliver:async(a,m)=>{log.push([a,m]);return true;}});return log;}
test('real hub delivery: what closes an OPEN child socket today (device revoke, sign out everywhere) and what does not (lineage revoke)',async()=>{
 // Direct device revoke of the child session delivers a close to that device.
 let x=await setup(),{claim,child}=await instantClaim(x,x.approver,'a'.repeat(64));await realtime(x).mint(child.access);await drained(x);
 assert.equal(await x.sessions.revoke({ownerId:'owner',deviceId:claim.deviceId}),true);
 assert.deepEqual(await drained(x),[['owner',{v:1,t:'close',deviceId:claim.deviceId}]],'device revoke closes the child socket');
 // Generation bump delivers a close for every socket of the account.
 x=await setup();{const r=await instantClaim(x,x.approver,'b'.repeat(64));await realtime(x).mint(r.child.access);}await drained(x);
 x.db.sqlite.prepare('UPDATE account_security SET generation=1').run();
 assert.equal((await drained(x)).length,1,'generation bump closes all sockets');
 // Lineage revoke (provider link or passkey) enqueues NOTHING. This is the same for a direct session today: an open socket ends at its closeAt (<= 5 minutes), and no new ticket or upgrade succeeds (proved above).
 for(const lineage of ['provider','passkey']){
  x=await setup();const a=lineage==='passkey'?await passkeySession(x):x.approver;{const r=await instantClaim(x,a,'c'.repeat(64));await realtime(x).mint(r.child.access);}await drained(x);
  if(lineage==='passkey')x.db.sqlite.prepare('UPDATE passkey_credentials SET revoked_at=?').run(NOW);else x.db.sqlite.prepare("UPDATE provider_identities SET revoked_at=? WHERE identity_id='id-owner'").run(NOW);
  const sent=await drained(x);
  assert.deepEqual(sent.filter(([,m])=>m.t==='close'),[],lineage+' revoke currently delivers no socket close (existing behavior for every session of that method)');
  // Migration 0083 (#57): the revoke now sends one content-free "changed" hint so other open clients refresh.
  assert.deepEqual(sent,[['owner',{v:1,t:'changed'}]],lineage+' revoke sends exactly one content-free account hint');
 }
});
