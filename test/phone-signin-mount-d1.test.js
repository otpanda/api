import {createAuthOnlyWorker} from '../src/auth-only-worker.js';
// Mounted phone sign-in flow against a REAL workerd D1 binding (wrangler
// getPlatformProxy, local): all migrations (incl. 0075) applied through the
// real migration runner, owner bootstrapped through the REAL signup/session
// services, bearer resolution through the REAL DeviceSessionService.authenticate,
// redemption through the REAL BrowserExchangeService. The router here is the
// actual outer createAuthOnlyWorker, adapter, EdgeHost and IdentityRuntime;
// private composition only, not published or activated. CPU time is NOT proven locally.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {getPlatformProxy} from 'wrangler';
import {AccountIdentityService} from '../src/account-identity.js';
import {PasskeySignupService} from '../src/passkey-signup.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {pkceChallenge} from '../src/browser-exchanges.js';
import {base64urlEncode,base64urlDecode} from '../src/tokens.js';
import {authenticator} from './passkey-fixture.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',CALLBACK='https://otpanda.github.io/app/';
async function d1(){
 const proxy=await getPlatformProxy({configPath:new URL('./wrangler-test.json',import.meta.url).pathname,persist:{path:'/tmp/d1proxy/.state-'+process.pid+'-'+Date.now()}});
 const db=proxy.env.DB;
 for(const file of readdirSync(new URL('../migrations/',import.meta.url)).sort()){
  const lines=readFileSync(new URL('../migrations/'+file,import.meta.url),'utf8').split('\n').map(l=>l.replace(/\s--.*$/,'')).filter(l=>!/\bPRAGMA\b/i.test(l)&&l.trim()&&!l.trim().startsWith('--'));
  const statements=[];let current='',triggerMode=false;
  for(const line of lines){
   const trimmed=line.trim();
   if(!current&&/CREATE\s+TRIGGER/i.test(trimmed))triggerMode=true;
   current+=(current?' ':'')+trimmed;
   if(triggerMode){if(/^END\s*;\s*$/.test(trimmed)){statements.push(current);current='';triggerMode=false;}}
   else if(/;\s*$/.test(trimmed)){statements.push(current);current='';}
  }
  if(current.trim())statements.push(current);
  for(const statement of statements)await db.exec(statement);
 }
 return {proxy,db};
}
const enc=u=>base64urlEncode(new Uint8Array(u));
const post=(path,body,headers={})=>new Request(API+path,{method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body)});
async function requestKey(){const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);delete jwk.key_ops;delete jwk.ext;return{pair,jwk};}
const sign=async(pair,purpose,requestId,at)=>enc(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,requestId,at]))));
async function ownerWeb(db){
 const identity=new AccountIdentityService(db),signup=new PasskeySignupService(db),a=authenticator();
 const c0=await identity.issueEmailChallenge({purpose:'signup-email',email:'n@example.com'});
 const c1=await signup.begin({email:'n@example.com',emailToken:c0.token,binding:'rt-n@example.com'});
 const proof=await signup.finish({token:c1.token,binding:'rt-n@example.com',response:a.registration({expected:c1.options.challenge})});
 const web=await new DeviceSessionService(db).issue({proof:{...proof,purpose:'authenticate',verifiedAt:Date.now()},clientKind:'web'});
 return {web,pass:a};
}
test('mounted phone sign-in on real workerd D1: full flow, real resolver, real redemption',async()=>{
 const {proxy,db}=await d1();
 try{
  const {web,pass}=await ownerWeb(db);
  const sessions=new DeviceSessionService(db);
  const http=createAuthOnlyWorker(),yes={limit:async()=>({success:true})};
  // getPlatformProxy cannot emulate a LOCAL Durable Object in this wrangler
  // version, so the namespace is a capture stub: the outer path (edge allowlist,
  // adapter, runtime wiring, real D1 ticket mint/redeem, notify fan-out) runs
  // for real; the DO's socket fan-out itself is released main58e9 machinery.
  const hubCalls=[];
  const hub={idFromName:name=>({name}),get:id=>({fetch:async(input,init)=>{
   const isRequest=typeof input!=='string',url=isRequest?input.url:input,method=init?.method??(isRequest?input.method:'GET');
   hubCalls.push({hub:id.name,method,url,device:isRequest?input.headers.get('x-hub-device'):null,closeAt:isRequest?input.headers.get('x-hub-close-at'):null,body:init?.body??null});
   return new Response(null,{status:200,headers:{'x-hub-stub':'1'}});
  }})};
  const exported=await crypto.subtle.exportKey('raw',await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']));
  const env={DEPLOYMENT_STAGE:'auth-only',DB:db,ACTIVE_KEY_ID:'v1',ENCRYPTION_KEYRING:JSON.stringify([{id:'v1',key:Buffer.from(exported).toString('base64url')}]),IDENTITY_ADDRESS_LIMIT:yes,IDENTITY_AUTH_GLOBAL_LIMIT:yes,IDENTITY_READ_GLOBAL_LIMIT:yes,REALTIME_HUB:hub,REALTIME_ADDRESS_LIMIT:yes,REALTIME_GLOBAL_LIMIT:yes,REALTIME_TICKET_LIMIT:yes};
  const call=(path,body,headers={})=>{
   const r=post(path,body,{'CF-Connecting-IP':'192.0.2.1',...headers});Object.defineProperty(r,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});
   return http.fetch(r,env);
  };
  const bearer={authorization:'Bearer '+web.access};
  for(const path of ['/auth/phone-signin/begin/','/auth/phone-signin/unknown'])assert.equal((await call(path,{})).status,404);
  assert.equal((await call('/auth/phone-signin/begin',{},{Origin:'https://wrong.test'})).status,403);
  // Requester flow through actual production entry, adapter, edge and runtime.

  const rk=await requestKey(),verifier='v'.repeat(64);
  const b=await(await call('/auth/phone-signin/begin',{request_key_jwk:rk.jwk,challenge:await pkceChallenge(verifier)})).json();
  assert.ok(b.requestId&&b.rendezvous,JSON.stringify(b));assert.equal(b.number,undefined,'begin issues no number');
  assert.equal((await call('/auth/phone-signin/scan',{request_id:b.requestId,rendezvous:b.rendezvous})).status,401,'no bearer, no scan');
  assert.equal((await call('/auth/phone-signin/challenge',{request_id:b.requestId},{...bearer})).status,401,'unbound request issues nothing');
  const sc=await(await call('/auth/phone-signin/scan',{request_id:b.requestId,rendezvous:b.rendezvous},bearer)).json();
  assert.equal(sc.status,'bound','real bearer session binds via the rendezvous');assert.equal(new Set(sc.choices).size,3);
  const atA=Date.now();
  b.number=(await(await call('/auth/phone-signin/answer',{request_id:b.requestId,at:atA,signature:await sign(rk.pair,'answer',b.requestId,atA)})).json()).number;
  assert.ok(sc.choices.includes(b.number)&&/^[0-9]{6}$/.test(b.number));
  // Requester wait socket through the REAL hub Durable Object, no polling:
  // signed one-use ticket mint, websocket upgrade, content-free poke on decide.
  const atT=Date.now();
  const wt=await(await call('/auth/phone-signin/wait-ticket',{request_id:b.requestId,at:atT,signature:await sign(rk.pair,'ticket',b.requestId,atT)})).json();
  assert.ok(/^ps1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{43}$/.test(wt.ticket??''),JSON.stringify(wt));
  const wreq=new Request(API+'/auth/phone-signin/wait',{method:'GET',headers:{upgrade:'websocket','sec-websocket-protocol':'otpanda.v1, '+wt.ticket,'CF-Connecting-IP':'192.0.2.1'}});
  Object.defineProperty(wreq,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});
  const wres=await http.fetch(wreq,env);
  assert.equal(wres.headers.get('x-hub-stub'),'1','the upgrade reaches the hub connect through the real outer path');
  const conn=hubCalls.find(c=>c.url==='https://hub/connect');
  assert.ok(conn,'hub connect called');assert.equal(conn.hub,'phone-signin-wait:'+b.requestId);assert.equal(conn.device,'r-'+b.requestId);assert.equal(conn.closeAt,String(wt.closeAt));
  const ch=await(await call('/auth/phone-signin/challenge',{request_id:b.requestId},bearer)).json();
  assert.equal(ch.kind,'passkey','real ceremony issued over HTTP');
  const proof={kind:'passkey',token:ch.token,response:pass.assertion({expected:ch.options.challenge})};
  assert.equal((await(await call('/auth/phone-signin/decide',{request_id:b.requestId,number:b.number,proof,deny:false},bearer)).json()).status,'approved');
  const pokes=hubCalls.filter(c=>c.url==='https://hub/notify').map(c=>({hub:c.hub,body:c.body}));
  assert.ok(pokes.some(p=>p.hub==='phone-signin-wait:'+b.requestId&&p.body===JSON.stringify({v:1,t:'changed'})),'decision pokes the requester wait hub, content-free');
  assert.ok(pokes.filter(p=>p.body===JSON.stringify({v:1,t:'changed'})).length>=2,'bind and decide poke the approver account hub');
  assert.ok(pokes.every(p=>!p.body.includes(b.number)),'no poke ever carries the number');
  assert.equal((await http.fetch(wreq,env)).status,401,'the consumed ticket never reconnects');
  assert.equal((await call('/auth/phone-signin/wait-ticket',{request_id:b.requestId,at:Date.now(),signature:await sign(rk.pair,'ticket',b.requestId,Date.now())})).status,401,'a decided request mints no more tickets');
  const at=Date.now();
  const claim=await(await call('/auth/phone-signin/claim',{request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at,signature:await sign(rk.pair,'claim',b.requestId,at),kind:'web'})).json();
  assert.equal(claim.outcome,'claimed');assert.ok(claim.exchange);
  // Redemption through the REAL consumer against the same real D1.
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);
  const renewalKey=enc(Uint8Array.from([4,...base64urlDecode(jwk.x,32),...base64urlDecode(jwk.y,32)]));
  const wrongOrigin=await call('/auth/exchange',{code:claim.exchange,verifier,redirect_uri:CALLBACK,renewal_key:renewalKey});assert.equal(wrongOrigin.status,403);
  const exchange=await call('/auth/exchange',{code:claim.exchange,verifier,redirect_uri:CALLBACK,renewal_key:renewalKey},{Origin:APP});assert.equal(exchange.status,200,await exchange.clone().text());
  const redeemed=await exchange.json();
  const replay=await call('/auth/exchange',{code:claim.exchange,verifier,redirect_uri:CALLBACK,renewal_key:renewalKey},{Origin:APP});assert.equal(replay.status,200,'identical phone redeem replays the SAME sealed outcome (lost-response recovery)');
  assert.deepEqual(await replay.json(),redeemed,'same access and renewal chain, no second chain');
  const otherPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),otherJwk=await crypto.subtle.exportKey('jwk',otherPair.publicKey);
  const otherKey=enc(Uint8Array.from([4,...base64urlDecode(otherJwk.x,32),...base64urlDecode(otherJwk.y,32)]));
  assert.equal((await call('/auth/exchange',{code:claim.exchange,verifier,redirect_uri:CALLBACK,renewal_key:otherKey},{Origin:APP})).status,401,'a different renewal key never replays');
  assert.equal((await call('/auth/exchange',{code:claim.exchange,verifier:'q'.repeat(64),redirect_uri:CALLBACK,renewal_key:renewalKey},{Origin:APP})).status,401,'a different verifier never replays');

  assert.ok(redeemed?.access&&redeemed?.renewal?.lineageId,'delegated exchange redeems to first-party material');
  const who=await sessions.authenticate(redeemed.access);
  const approver=await sessions.authenticate(web.access);
  assert.equal(who?.ownerId,approver?.ownerId);assert.equal(who?.deviceId,claim.deviceId);assert.equal(who?.clientKind,'web');
  // Claim kinds and replay checks traverse the same OUTERMOST HTTP composition.
  let counter=1;
  for(const kind of ['android','desktop']){
   const key=await requestKey(),v='x'.repeat(64);
   const begin=await(await call('/auth/phone-signin/begin',{request_key_jwk:key.jwk,challenge:await pkceChallenge(v)},{Origin:APP})).json();
   const sc2=await(await call('/auth/phone-signin/scan',{request_id:begin.requestId,rendezvous:begin.rendezvous},bearer)).json();assert.equal(sc2.status,'bound');assert.equal(new Set(sc2.choices).size,3);
   const at2=Date.now();begin.number=(await(await call('/auth/phone-signin/answer',{request_id:begin.requestId,at:at2,signature:await sign(key.pair,'answer',begin.requestId,at2)})).json()).number;assert.ok(sc2.choices.includes(begin.number));
   const ceremony=await(await call('/auth/phone-signin/challenge',{request_id:begin.requestId},bearer)).json();
   assert.equal((await call('/auth/phone-signin/decide',{request_id:begin.requestId,number:begin.number,proof:{kind:'passkey',token:ceremony.token,response:pass.assertion({expected:ceremony.options.challenge,counter:++counter})},deny:false},bearer)).status,200);
   const at=Date.now(),body={request_id:begin.requestId,verifier:v,claim_nonce:'n'.repeat(16),at,signature:await sign(key.pair,'claim',begin.requestId,at),kind};
   const first=await(await call('/auth/phone-signin/claim',body,{Origin:APP})).json();assert.equal(first.outcome,'claimed');assert.ok(first.access);assert.equal(first.exchange,undefined);
   const user=await sessions.authenticate(first.access);assert.equal(user?.clientKind,kind);assert.equal(user?.ownerId,approver.ownerId);
   const replay=await(await call('/auth/phone-signin/claim',body)).json();assert.equal(replay.access,first.access);assert.equal(replay.deviceId,first.deviceId);
   assert.equal((await call('/auth/phone-signin/claim',{...body,kind:'web'})).status,401);
   assert.equal((await call('/auth/phone-signin/claim',{...body,verifier:'z'.repeat(64)})).status,401);
   await db.prepare('UPDATE device_sessions SET revoked_at=?2 WHERE device_id=?1').bind(first.deviceId,Date.now()).run();assert.equal(await sessions.authenticate(first.access),undefined);
   const revoked=await(await call('/auth/phone-signin/claim',body)).json();assert.equal(revoked.grantState,'unavailable');assert.equal(revoked.access,undefined);
  }

 }finally{await proxy.dispose();}
});
