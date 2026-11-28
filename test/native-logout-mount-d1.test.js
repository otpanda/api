import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {getPlatformProxy} from 'wrangler';
import {createAuthOnlyWorker} from '../src/auth-only-worker.js';
import {AccountIdentityService} from '../src/account-identity.js';
import {PasskeySignupService} from '../src/passkey-signup.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {NativeSessionService,nativeMessage,NATIVE_REDIRECT} from '../src/native-sessions.js';
import {pkceChallenge} from '../src/browser-exchanges.js';
import {base64urlEncode} from '../src/tokens.js';
import {authenticator} from './passkey-fixture.js';
const API='https://otpanda-api.abrahammurciano.workers.dev';
// Native logout receipt, mounted against a REAL workerd D1 binding (wrangler
// getPlatformProxy, local) through the current auth-only-worker composition: the
// identical signed request against its spent challenge settles 204 even after the
// 60s challenge TTL (lost-response journal settling); every conflict stays an
// indistinguishable 401 invalid_grant. CPU time is NOT proven locally.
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
const limiter=()=>({limit:async()=>({success:true})});
function env(db){
 const e={DEPLOYMENT_STAGE:'auth-only',AUTH_ONLY_SIGNUP_EMAIL:'owner@example.test',DB:db,BREVO_API_KEY:'synthetic',BREVO_SENDER_EMAIL:'project@example.test',BREVO_REPLY_TO_EMAIL:'project@example.test',NATIVE_AUTH_ENABLED:'1'};
 for(const k of ['SIGNUP_ADDRESS_LIMIT','SIGNUP_GLOBAL_LIMIT','SIGNUP_VERIFY_ADDRESS_LIMIT','SIGNUP_VERIFY_GLOBAL_LIMIT','IDENTITY_ADDRESS_LIMIT','IDENTITY_AUTH_GLOBAL_LIMIT','IDENTITY_READ_GLOBAL_LIMIT'])e[k]=limiter();
 return e;
}
const enc=u=>base64urlEncode(new Uint8Array(u));
async function newKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);return{priv:k.privateKey,pub:enc(await crypto.subtle.exportKey('raw',k.publicKey))};}
const post=(path,body)=>{const r=new Request(API+path,{method:'POST',headers:{'CF-Connecting-IP':'192.0.2.1','Content-Type':'application/json'},body:JSON.stringify(body)});Object.defineProperty(r,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});return r;};
async function device(db,web,verifier){
 const key=await newKey(),native=new NativeSessionService(db);
 const m=await native.mint({sourceDeviceId:web.deviceId,challenge:await pkceChallenge(verifier),redirectUri:NATIVE_REDIRECT});
 const e=await native.exchange({code:m.code,verifier,redirectUri:NATIVE_REDIRECT,renewalKey:key.pub});
 return {key,deviceId:e.deviceId,access:e.access};
}
async function logout(worker,e,ctx,{key,deviceId,purpose='logout'}){
 const ch=await(await worker.fetch(post('/auth/native/challenge',{device_id:deviceId,purpose}),e,ctx)).json();
 const signature=enc(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.priv,nativeMessage({purpose,deviceId,nonce:ch.nonce,expiresAt:ch.expires_at})));
 return {nonce:ch.nonce,expiresAt:ch.expires_at,signature,deviceId};
}

test('mounted native logout receipt: replay settles 204 even after expiry; conflicts 401; devices isolated',async()=>{
 const {proxy,db}=await d1(),worker=createAuthOnlyWorker(),e=env(db),ctx={waitUntil(){}};
 try{
  const identity=new AccountIdentityService(db),signup=new PasskeySignupService(db),a=authenticator();
  const c0=await identity.issueEmailChallenge({purpose:'signup-email',email:'n@example.com'});
  const c1=await signup.begin({email:'n@example.com',emailToken:c0.token,binding:'rt-n@example.com'});
  const proof=await signup.finish({token:c1.token,binding:'rt-n@example.com',response:a.registration({expected:c1.options.challenge})});
  const web=await new DeviceSessionService(db).issue({proof:{...proof,purpose:'authenticate',verifiedAt:Date.now()},clientKind:'web'});
  const d1v=await device(db,web,'n'.repeat(43)),d2v=await device(db,web,'o'.repeat(43));
  const send=b=>worker.fetch(post('/auth/native/logout',{device_id:b.deviceId,expires_at:b.expiresAt,nonce:b.nonce,signature:b.signature}),e,ctx);
  // Signed logout: 204.
  const req1=await logout(worker,e,ctx,d1v);
  assert.equal((await send(req1)).status,204);
  assert.equal(await db.prepare('SELECT revoked_at r FROM device_sessions WHERE device_id=?').bind(d1v.deviceId).first().then(r=>r.r!==null),true);
  // Lost-204 replay of the IDENTICAL signed request: 204 receipt, no second effect.
  assert.equal((await send(req1)).status,204,'identical replay settles');
  // Conflicts stay 401 invalid_grant: wrong key, renew-purpose spend, other device.
  const wrong=await newKey();
  assert.equal((await send({...req1,signature:enc(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},wrong.priv,nativeMessage({purpose:'logout',deviceId:req1.deviceId,nonce:req1.nonce,expiresAt:req1.expiresAt})))})).status,401,'wrong key');
  const renewCh=await(await worker.fetch(post('/auth/native/challenge',{device_id:d2v.deviceId,purpose:'renew'}),e,ctx)).json();
  const renewAsLogout={deviceId:d2v.deviceId,nonce:renewCh.nonce,expiresAt:renewCh.expires_at,signature:enc(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},d2v.key.priv,nativeMessage({purpose:'logout',deviceId:d2v.deviceId,nonce:renewCh.nonce,expiresAt:renewCh.expires_at})))};
  assert.equal((await send(renewAsLogout)).status,401,'renew-purpose nonce cannot log out');
  assert.equal((await send({...req1,deviceId:d2v.deviceId,signature:enc(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},d2v.key.priv,nativeMessage({purpose:'logout',deviceId:d2v.deviceId,nonce:req1.nonce,expiresAt:req1.expiresAt})))})).status,401,'other device cannot claim the receipt');
  // Isolation: the second device is still live and logs out on its own challenge.
  const sessions=new DeviceSessionService(db);
  assert.ok(await sessions.authenticate(d2v.access),'other native device untouched');
  const req2=await logout(worker,e,ctx,d2v);
  assert.equal((await send(req2)).status,204);
  assert.equal(await sessions.authenticate(d2v.access),undefined);
  // Past the 60s challenge TTL and the actual scheduled cleanup (which reclaims the
  // spent challenges, the revoked devices and their keys): the identical signed
  // requests still settle 204 from the durable receipts.
  const {cleanupIdentity}=await import('../src/identity-cleanup.js');
  await db.prepare('UPDATE native_challenges SET expires_at=expires_at-120000').run();
  await cleanupIdentity({db,clock:Date.now,limit:100});
  assert.equal(await db.prepare('SELECT count(*) n FROM native_challenges').first().then(r=>r.n),0,'challenge rows reclaimed');
  assert.equal(await db.prepare('SELECT count(*) n FROM native_keys WHERE device_id=?').bind(d1v.deviceId).first().then(r=>r.n),0,'device key reclaimed with the device row');
  assert.equal((await send(req1)).status,204,'receipt survives cleanup and expiry');
  assert.equal((await send(req2)).status,204,'second device receipt survives too');
  // The receipt dies only with the account.
  await db.prepare('DELETE FROM accounts WHERE owner_id=?').bind(proof.ownerId).run();
  assert.equal((await send(req1)).status,401,'receipt purged with the account');
 }finally{await proxy.dispose?.();}
});

test('mounted concurrent logout operations: distinct challenges race to one receipt; identical requests settle',async()=>{
 const {proxy,db}=await d1(),worker=createAuthOnlyWorker(),e=env(db),ctx={waitUntil(){}};
 try{
  const identity=new AccountIdentityService(db),signup=new PasskeySignupService(db),a=authenticator();
  const c0=await identity.issueEmailChallenge({purpose:'signup-email',email:'race@example.com'});
  const c1=await signup.begin({email:'race@example.com',emailToken:c0.token,binding:'rt-race@example.com'});
  const proof=await signup.finish({token:c1.token,binding:'rt-race@example.com',response:a.registration({expected:c1.options.challenge})});
  const web=await new DeviceSessionService(db).issue({proof:{...proof,purpose:'authenticate',verifiedAt:Date.now()},clientKind:'web'});
  const send=b=>worker.fetch(post('/auth/native/logout',{device_id:b.deviceId,expires_at:b.expiresAt,nonce:b.nonce,signature:b.signature}),e,ctx);
  // Two DISTINCT valid challenges for one device, both signed before either request lands.
  const d3v=await device(db,web,'r'.repeat(43));
  const r1=await logout(worker,e,ctx,d3v),r2=await logout(worker,e,ctx,d3v);
  const results=await Promise.all([send(r1),send(r2)]);
  const statuses=results.map(x=>x.status).sort();
  assert.deepEqual(statuses,[204,401],'exactly one distinct operation completes');
  assert.equal(await db.prepare('SELECT count(*) n FROM native_logout_receipts WHERE device_id=?').bind(d3v.deviceId).first().then(r=>r.n),1,'one receipt per device');
  const winner=results[0].status===204?r1:r2,loser=winner===r1?r2:r1;
  assert.equal((await send(winner)).status,204,'the completed operation replays');
  assert.equal((await send(loser)).status,401,'the losing distinct operation never settles');
  // Concurrent IDENTICAL requests: at least one 204 immediately; the request always settles afterwards.
  const d4v=await device(db,web,'s'.repeat(43));
  const r3=await logout(worker,e,ctx,d4v);
  const same=await Promise.all([send(r3),send(r3)]);
  assert.ok(same.some(x=>x.status===204),'at least one concurrent identical request completes');
  assert.equal((await send(r3)).status,204,'identical request settles on replay');
  assert.equal(await db.prepare('SELECT count(*) n FROM native_logout_receipts WHERE device_id=?').bind(d4v.deviceId).first().then(r=>r.n),1,'still one receipt');
 }finally{await proxy.dispose?.();}
});
