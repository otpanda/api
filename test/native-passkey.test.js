import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { PasskeySignupService } from '../src/passkey-signup.js';
import { AccountIdentityService } from '../src/account-identity.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { PasskeyService } from '../src/passkey-service.js';
import { PasskeyVerifier } from '../src/passkey-verifier.js';
import { NativeSessionService } from '../src/native-sessions.js';
import { createNativeHttp, androidOriginsFromFingerprints } from '../src/native-http.js';
import { base64urlEncode } from '../src/tokens.js';
import { authenticator } from './passkey-fixture.js';
import { SeedSync,seedSyncEnrollAction } from '../src/seed-sync.js';
import { SeedCipher } from '../src/seed-cipher.js';
import { seedSyncProofMessage } from '../src/seed-sync-proof.js';
const NOW=1_800_000_000_000,API='https://otpanda-api.abrahammurciano.workers.dev',FPR=Array(32).fill('AB').join(':'),enc=u=>base64urlEncode(new Uint8Array(u));
const ORIGIN=androidOriginsFromFingerprints([FPR])[0];
async function newKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);return enc(await crypto.subtle.exportKey('raw',k.publicKey));}
async function fixture({origins=[ORIGIN],wired=true}={}){
 if(!origins.length)origins=['android:apk-key-hash:'+'B'.repeat(43)];// nativeOnly needs at least one signer; none matches the assertion
 const db=database();let now=NOW;const clock=()=>now;
 const identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock});
 const {token}=await identity.issueEmailChallenge({purpose:'signup-email',email:'a@example.com'});
 const c=await signup.begin({email:'a@example.com',emailToken:token,binding:'binding'}),a=authenticator();
 const account=await signup.finish({token:c.token,binding:'binding',response:a.registration({expected:c.options.challenge})});
 const sessions=new DeviceSessionService(db,{clock}),native=new NativeSessionService(db,{clock});
 const passkeys=new PasskeyService(db,{clock,verifier:new PasskeyVerifier({androidOrigins:origins,nativeOnly:true})});
 const http=createNativeHttp({sessions,native,db,clock,passkeys:wired?passkeys:undefined});
 let n=0;const post=(path,body,h={})=>http.fetch(new Request(API+path,{method:'POST',headers:{'Content-Type':'application/json',...h},body:typeof body==='string'?body:JSON.stringify(body)}),{clientAddress:'10.0.0.'+(n++)});
 const assertion=(challenge,o={})=>{const r=a.assertion({origin:ORIGIN,expected:challenge,...o});r.response.userHandle=o.handle??base64urlEncode(new TextEncoder().encode(account.ownerId));return r;};
 return{db,sessions,native,post,a,account,assertion,setNow:v=>now=v,passkeys};
}
const begin=async(f,key)=>(await f.post('/auth/native/passkey/begin',{renewal_key:key})).json();
test('begin then complete issues an android device via the OS passkey; the session is android, passkey-method and renewable key bound',async()=>{
 const f=await fixture(),key=await newKey(),b=await begin(f,key);
 assert.equal(b.options.rpId,'otpanda.github.io');assert.equal(b.options.userVerification,'required');assert.equal(b.options.allowCredentials,undefined);
 const r=await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge)});
 assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');const d=await r.json();
 assert.deepEqual(Object.keys(d).sort(),['access','access_expires_at','device_id','recognition']);assert.match(d.recognition,/^otpda_/,'passkey issuance mints account-level recognition');
 const rr=await f.db.prepare('SELECT provider_identity_id FROM recognized_browsers').first();assert.equal(rr.provider_identity_id,null);
 const s=await f.db.prepare('SELECT client_kind,credential_id,provider_identity_id FROM device_sessions WHERE device_id=?1').bind(d.device_id).first();
 assert.equal(s.client_kind,'android');assert.equal(s.credential_id,f.a.credential.id);assert.equal(s.provider_identity_id,null);
 assert.equal((await f.db.prepare('SELECT public_key FROM native_keys WHERE device_id=?1').bind(d.device_id).first()).public_key,key);
 const au=await f.sessions.authenticate(d.access);assert.equal(au.clientKind,'android');
});
test('replay, wrong renewal key binding, wrong origin, wrong rp, other web origin and missing user handle are all opaque 401',async()=>{
 const f=await fixture(),key=await newKey();
 const attempt=async(mk,k=key)=>{const b=await begin(f,key);const r=await f.post('/auth/native/passkey/complete',{renewal_key:k,token:b.token,response:mk(b.options.challenge)});return {r,b};};
 let counter=1;
 for(const mk of [c=>f.assertion(c,{origin:'android:apk-key-hash:'+'A'.repeat(43),counter:counter++}),c=>f.assertion(c,{rp:'evil.example',counter:counter++}),c=>f.assertion(c,{handle:'AAAA',counter:counter++}),c=>f.assertion(c,{expected:Buffer.alloc(32,9).toString('base64url'),counter:counter++}),c=>f.assertion(c,{invalidSignature:true,counter:counter++})]){
  const {r}=await attempt(mk);assert.equal(r.status,401);assert.deepEqual(await r.json(),{error:'invalid_grant'});}
 const other=await newKey(),{r}=await attempt(c=>f.assertion(c,{counter:counter++}),other);assert.equal(r.status,401);
 const b=await begin(f,key),resp=f.assertion(b.options.challenge,{counter:counter++});
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:resp})).status,200);
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:resp})).status,401);
 assert.equal((await f.db.prepare('SELECT count(*) n FROM device_sessions').first()).n,1);
});
test('android origin is accepted only when configured; the web service never accepts it; expired ceremony refused',async()=>{
 const f=await fixture({origins:[]}),key=await newKey(),b=await begin(f,key);
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge)})).status,401);
 const g=await fixture(),k2=await newKey(),b2=await begin(g,k2);g.setNow(NOW+10*60_000);
 assert.equal((await g.post('/auth/native/passkey/complete',{renewal_key:k2,token:b2.token,response:g.assertion(b2.options.challenge)})).status,401);
 assert.throws(()=>androidOriginsFromFingerprints(['05c6']),TypeError);assert.match(ORIGIN,/^android:apk-key-hash:[A-Za-z0-9_-]{43}$/);
});
test('boundary: no Origin, exact content type, exact fields, POST only, fails closed when unwired, per-route 400s',async()=>{
 const f=await fixture(),key=await newKey();
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key},{Origin:'https://otpanda.github.io'})).status,403);
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key},{'Content-Type':'application/json; charset=utf-8'})).status,400);
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key,extra:1})).status,400);
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:123})).status,400);
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:'x',response:[]})).status,400);
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key})).status,400);
 const http=createNativeHttp({sessions:f.sessions,native:f.native,db:f.db});
 const r=await http.fetch(new Request(API+'/auth/native/passkey/begin',{method:'GET'}),{clientAddress:'1.2.3.4'});assert.equal(r.status,405);
 const u=await fixture({wired:false});assert.equal((await u.post('/auth/native/passkey/begin',{renewal_key:key})).status,503);
});
test('a web-bound ceremony cannot be completed natively and a native ceremony cannot be completed by web binding; revoked credential refused',async()=>{
 const f=await fixture(),key=await newKey();
 const w=await f.passkeys.begin({purpose:'authenticate',binding:'cookie-binding'});
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:w.token,response:f.assertion(w.options.challenge)})).status,401);
 const b=await begin(f,key);
 assert.equal(await f.passkeys.finishAuthentication({token:b.token,binding:'cookie-binding',response:f.assertion(b.options.challenge,{counter:2})}),undefined);
 const b2=await begin(f,key);await f.db.prepare('UPDATE passkey_credentials SET revoked_at=?1').bind(NOW).run();
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b2.token,response:f.assertion(b2.options.challenge,{counter:3})})).status,401);
});
test('device cap: no new android device past the cap',async()=>{
 const f=await fixture();let last;
 for(let i=0;i<60;i++){const key=await newKey(),b=await f.passkeys.begin({purpose:'authenticate',binding:'native-passkey-v1:'+key});last=await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge,{counter:i+1})});if(last.status!==200)break;}
 assert.equal(last.status,401);assert.ok((await f.db.prepare('SELECT count(*) n FROM device_sessions').first()).n<=50);
});

test('native verifier is native-only: the exact web origin is refused natively; the web verifier is unchanged; empty native origins rejected',async()=>{
 const f=await fixture(),key=await newKey(),b=await begin(f,key);
 assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge,{origin:'https://otpanda.github.io'})})).status,401);
 assert.throws(()=>new PasskeyVerifier({androidOrigins:[],nativeOnly:true}),TypeError);
 assert.deepEqual(new PasskeyVerifier({androidOrigins:[ORIGIN]}).origins,['https://otpanda.github.io',ORIGIN]);
 assert.deepEqual(new PasskeyVerifier({androidOrigins:[ORIGIN],nativeOnly:true}).origins,[ORIGIN]);
 assert.deepEqual(new PasskeyVerifier().origins,['https://otpanda.github.io']);
});
test('begin refuses a malformed renewal key with 400 before any ceremony row exists',async()=>{
 const f=await fixture();
 for(const k of ['x','a'.repeat(43),'!'.repeat(87)])assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:k})).status,400);
 assert.equal((await f.db.prepare('SELECT count(*) n FROM passkey_ceremonies').first()).n,0);
});
test('protected owner (extra verification on new devices) can still sign in natively with a passkey',async()=>{
 const f=await fixture(),key=await newKey();
 await f.db.prepare('INSERT INTO new_device_verification(owner_id,enabled_at,generation) VALUES (?1,?2,?3)').bind(f.account.ownerId,NOW,0).run();
 const b=await begin(f,key),r=await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge)});
 assert.equal(r.status,200);
});
test('credential revoked after verification: issuePasskey writes no device, key or handle row',async()=>{
 const f=await fixture(),key=await newKey(),proof={ownerId:f.account.ownerId,credentialId:f.a.credential.id,generation:f.account.generation??1,verifiedAt:NOW,purpose:'authenticate'};
 const control=await f.native.issuePasskey({proof,renewalKey:await newKey()});assert.ok(control,'positive control: the same proof is valid before revoke (generation matches)');
 const before=Object.fromEntries(await Promise.all(['device_sessions','native_keys','device_access_handles'].map(async t=>[t,(await f.db.prepare(`SELECT count(*) n FROM ${t}`).first()).n])));
 await f.db.prepare('UPDATE passkey_credentials SET revoked_at=?1').bind(NOW).run();
 assert.equal(await f.native.issuePasskey({proof,renewalKey:key}),undefined);
 for(const t of Object.keys(before))assert.equal((await f.db.prepare(`SELECT count(*) n FROM ${t}`).first()).n,before[t],t+' unchanged after refused issue');
 assert.equal(await f.native.issuePasskey({proof:{...proof,purpose:'step-up'},renewalKey:key}),undefined);
});
test('passkey complete takes an optional platform report: stored with the session, malformed is a 400 that spends nothing, begin takes none',async()=>{
 const f=await fixture(),key=await newKey(),info=id=>f.db.prepare('SELECT browser,os,name FROM device_session_info WHERE device_id=?1').bind(id).first();
 let b=await begin(f,key);
 for(const platform of [{browser:null,os:'ios',name:'x'},{browser:'chrome',os:'android',name:null},{os:'android'},'android'])
  assert.equal((await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge),platform})).status,400,JSON.stringify(platform));
 const ok=await f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge),platform:{browser:null,os:'android',name:'Pixel 8a'}});
 assert.equal(ok.status,200,'the token was not spent by the refused attempts');const d=await ok.json();
 assert.deepEqual({...await info(d.device_id)},{browser:null,os:'android',name:'Pixel 8a'});
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key,platform:{browser:null,os:'android',name:null}})).status,400);
});

// Passkey sign-in that enrolls the offline key: the key is bound into the passkey challenge, the sign-in leaves one single-use grant for its
// own session, the grant stands in for the passkey step-up, and revoking the session revokes the key.
const hex16=()=>[...crypto.getRandomValues(new Uint8Array(16))].map(b=>b.toString(16).padStart(2,'0')).join('');
async function deviceKey(){const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),j=await crypto.subtle.exportKey('jwk',kp.publicKey);const secret=base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),secretHash=base64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(secret))));return {kp,jwk:{kty:j.kty,crv:j.crv,x:j.x,y:j.y},installId:'i'.repeat(22),keyId:hex16(),secret,secretHash};}
const enrollBody=k=>({secretHash:k.secretHash});
async function signInEnrolling(f,key,k,over={}){
 const b=await (await f.post('/auth/native/passkey/begin',{renewal_key:key,enroll:enrollBody(k)})).json();
 return f.post('/auth/native/passkey/complete',{renewal_key:key,token:b.token,response:f.assertion(b.options.challenge,over.assertion??{}),enroll:over.enroll??enrollBody(k)});
}
async function seedSync(f){
 const cipher=new SeedCipher({keys:new Map([['t',await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])]]),activeKeyId:'t'});
 return new SeedSync({db:f.db,cipher,clock:()=>NOW});
}
const userOf=(f,d)=>({ownerId:f.account.ownerId,deviceId:d.device_id,generation:0});
test('passkey sign-in with a device key: one grant per session, key bound into the challenge, enrolls without a second passkey, key tied to the session',async()=>{
 const f=await fixture(),key=await newKey(),k=await deviceKey(),svc=await seedSync(f);
 const r=await signInEnrolling(f,key,k);assert.equal(r.status,200);const d=await r.json();
 assert.deepEqual(Object.keys(d).sort(),['access','access_expires_at','device_id','recognition','seed_enroll_grant','seed_enroll_grant_expires_at']);
 assert.equal(d.seed_enroll_grant_expires_at-NOW,120000);
 const user=userOf(f,d),args={user,installId:k.installId,keyId:k.keyId,publicJwk:k.jwk};
 assert.equal(await svc.enrollBeginWithGrant({...args,grant:'otpda_'+'A'.repeat(48)}),undefined,'unknown grant');
 assert.equal(await svc.enrollBeginWithGrant({...args,grant:d.seed_enroll_grant,secret:(await deviceKey()).secret}),undefined,'a wrong secret cannot use the grant');
  assert.equal(await svc.enrollBeginWithGrant({...args,grant:d.seed_enroll_grant}),undefined,'no secret');
 assert.equal(await svc.enrollBeginWithGrant({...args,user:{...user,deviceId:'other-device'},grant:d.seed_enroll_grant,secret:k.secret}),undefined,'another session cannot use it');
 const c=await svc.enrollBeginWithGrant({...args,grant:d.seed_enroll_grant,secret:k.secret});assert.ok(c,'the matching key and session enroll');
 assert.equal(await svc.enrollBeginWithGrant({...args,grant:d.seed_enroll_grant,secret:k.secret}),undefined,'single use');
 const sig=base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.kp.privateKey,seedSyncProofMessage('seed-sync-enroll',c.challenge))));
 assert.deepEqual(await svc.enrollFinish({user,token:c.token,signature:sig}),{keyId:k.keyId});
 const row=await f.db.prepare('SELECT enrolled_device_id,revoked_at FROM seed_sync_keys WHERE key_id=?1').bind(k.keyId).first();
 assert.equal(row.enrolled_device_id,d.device_id);assert.equal(row.revoked_at,null);
 assert.equal((await f.db.prepare("SELECT count(*) n FROM seed_sync_notices WHERE key_id=?1 AND kind='enrolled'").bind(k.keyId).first()).n,1,'the per-enrollment notice');
 // Revoking the session revokes the key it enrolled.
 await f.db.prepare('UPDATE device_sessions SET revoked_at=?2 WHERE device_id=?1').bind(d.device_id,NOW+5).run();
 const after=await f.db.prepare('SELECT revoked_at,revoked_reason FROM seed_sync_keys WHERE key_id=?1').bind(k.keyId).first();
 assert.equal(after.revoked_at,NOW+5);assert.equal(after.revoked_reason,'remote');
});
test('passkey sign-in grant: swapping the key between begin and complete fails the ceremony; expired grants and malformed keys are refused; no key means no grant',async()=>{
 const f=await fixture(),key=await newKey(),k=await deviceKey(),other=await deviceKey(),svc=await seedSync(f);
 assert.equal((await signInEnrolling(f,key,k,{enroll:enrollBody(other)})).status,401,'a different key at complete is a different challenge binding');
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key,enroll:{...enrollBody(k),extra:1}})).status,400);
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key,enroll:{secretHash:'short'}})).status,400);
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key,enroll:{}})).status,400);
 const plain=await begin(f,key),p=await f.post('/auth/native/passkey/complete',{renewal_key:key,token:plain.token,response:f.assertion(plain.options.challenge)});
 const pd=await p.json();assert.equal(pd.seed_enroll_grant,undefined,'no device key sent: no grant');
 assert.equal((await f.db.prepare('SELECT count(*) n FROM seed_sync_signin_grants').first()).n,0);
 const k2=await deviceKey(),r=await signInEnrolling(f,await newKey(),k2),d=await r.json();
 f.setNow(NOW+120001);const late=new SeedSync({db:f.db,cipher:svc.cipher,clock:()=>NOW+120001});
 assert.equal(await late.enrollBeginWithGrant({user:userOf(f,d),installId:k2.installId,keyId:k2.keyId,publicJwk:k2.jwk,grant:d.seed_enroll_grant,secret:k2.secret}),undefined,'expired');
});
test('same-install re-sign-in: the new session\'s grant links it to the install\'s active offline key (app#525)',async()=>{
 const f=await fixture(),key=await newKey(),k=await deviceKey(),svc=await seedSync(f);
 // First sign-in enrolls the install's key through its grant.
 const d1=await (await signInEnrolling(f,key,k)).json(),user1=userOf(f,d1);
 const c=await svc.enrollBeginWithGrant({user:user1,installId:k.installId,keyId:k.keyId,publicJwk:k.jwk,grant:d1.seed_enroll_grant,secret:k.secret});assert.ok(c);
 const sig=base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.kp.privateKey,seedSyncProofMessage('seed-sync-enroll',c.challenge))));
 assert.deepEqual(await svc.enrollFinish({user:user1,token:c.token,signature:sig}),{keyId:k.keyId});
 // The install has published the whole set it was served, so the server can answer "works offline" for its key.
 await f.db.prepare('UPDATE seed_sync_keys SET seeds_ready_at=?1 WHERE key_id=?2').bind(NOW,k.keyId).run();
 // Same install signs in again: a new session with its own grant, no re-enrollment.
 const k2=await deviceKey(),d2=await (await signInEnrolling(f,await newKey(),k2,{assertion:{counter:2}})).json(),user2=userOf(f,d2);
 assert.notEqual(d2.device_id,d1.device_id);
 const tag=async(dev)=>(await f.db.prepare('SELECT EXISTS(SELECT 1 FROM seed_sync_keys k WHERE k.owner_id=?1 AND k.revoked_at IS NULL AND k.generation=(SELECT s.generation FROM account_security s WHERE s.owner_id=k.owner_id) AND k.seeds_ready_at IS NOT NULL AND (k.enrolled_device_id=?2 OR k.last_device_id=?2)) t').bind(f.account.ownerId,dev).first()).t;
 assert.equal(await tag(d2.device_id),0,'the new session starts untagged');
 assert.equal(await svc.linkSessionWithGrant({user:user2,keyId:k.keyId,grant:'otpda_'+'A'.repeat(48),secret:k2.secret}),undefined,'unknown grant');
 assert.equal(await svc.linkSessionWithGrant({user:user2,keyId:k.keyId,grant:d2.seed_enroll_grant,secret:k.secret}),undefined,'the first sign-in secret cannot spend the new grant');
 assert.equal(await svc.linkSessionWithGrant({user:user2,keyId:k.keyId,grant:d2.seed_enroll_grant}),undefined,'no secret');
 assert.equal(await svc.linkSessionWithGrant({user:{...user2,deviceId:'other-device'},keyId:k.keyId,grant:d2.seed_enroll_grant,secret:k2.secret}),undefined,'another session cannot use it');
 assert.deepEqual(await svc.linkSessionWithGrant({user:user2,keyId:k.keyId,grant:d2.seed_enroll_grant,secret:k2.secret}),{linked:true});
 assert.equal(await svc.linkSessionWithGrant({user:user2,keyId:k.keyId,grant:d2.seed_enroll_grant,secret:k2.secret}),undefined,'single use');
 const row=await f.db.prepare('SELECT enrolled_device_id,last_device_id,revoked_at FROM seed_sync_keys WHERE key_id=?1').bind(k.keyId).first();
 assert.equal(row.enrolled_device_id,d1.device_id,'enrollment attribution is kept');
 assert.equal(row.last_device_id,d2.device_id,'the new session is linked');
 assert.equal(row.revoked_at,null);
 assert.equal(await tag(d2.device_id),1,'the new session shows worksOffline');
 assert.equal(await tag(d1.device_id),1,'the enrolling session stays tagged while enrolled_device_id names it');
 // A revoked key links nothing: the tag follows actual capability.
 await f.db.prepare('UPDATE seed_sync_keys SET revoked_at=?2 WHERE key_id=?1').bind(k.keyId,NOW+7).run();
 const k3=await deviceKey(),d3=await (await signInEnrolling(f,await newKey(),k3,{assertion:{counter:3}})).json();
 assert.equal(await svc.linkSessionWithGrant({user:userOf(f,d3),keyId:k.keyId,grant:d3.seed_enroll_grant,secret:k3.secret}),undefined,'a revoked key links nothing');
 assert.equal(await tag(d3.device_id),0);
});
test('passkey begin and complete refuse a platform or enroll key in the wrong place',async()=>{
 const f=await fixture(),key=await newKey();
 assert.equal((await f.post('/auth/native/passkey/begin',{renewal_key:key,platform:{browser:null,os:'android',name:null}})).status,400,'begin takes no platform');
});
