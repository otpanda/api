import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { NativeSessionService, DESKTOP_PROFILE } from '../src/native-sessions.js';
import { createDeviceKeyHttp, DEVICE_KEY_PROFILES } from '../src/device-key-http.js';
import { GoogleDeviceEnrollment } from '../src/google-device-enrollment.js';
import { DurableDeviceKeys } from '../src/durable-device-keys.js';
import { FirstPasskeyEnrollment } from '../src/first-passkey-enrollment.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { deviceProofMessage } from '../src/device-key-proof.js';
import { hashText } from '../src/sessions.js';
import { base64urlEncode } from '../src/tokens.js';
import { pkceChallenge } from '../src/browser-exchanges.js';
import { CodeCipher } from '../src/code-cipher.js';
import { createIdentityRuntime } from '../src/identity-runtime.js';
const NOW=1_800_000_000_000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
const REDIR='http://127.0.0.1:49300/cb/'+'a'.repeat(43),verifier='e'.repeat(43);
const GRANT_KEY=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
const enc=u=>base64urlEncode(new Uint8Array(u));
async function ecKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),j=await crypto.subtle.exportKey('jwk',k.publicKey);return{k,jwk:{kty:j.kty,crv:j.crv,x:j.x,y:j.y}};}
const sign=async(k,c)=>enc(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.k.privateKey,deviceProofMessage(c)));
async function renewalKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);return enc(await crypto.subtle.exportKey('raw',k.publicKey));}
// Account with a Google identity; a web session holding a first-method grant; a REAL desktop sign-in through the
// web-handoff exchange, which consumes the carried web grant and returns this desktop device's own 120 s grant.
async function fx(){
 const db=database(),clock=()=>NOW;
 db.sqlite.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run('owner',NOW);
 db.sqlite.prepare('INSERT INTO account_emails VALUES(?,?,?,?)').run('owner','a@gmail.com',NOW,NOW);
 db.sqlite.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run('owner');
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('one','owner','google','https://accounts.google.com','one','a@gmail.com',?)").run(NOW);
 const sessions=new DeviceSessionService(db,{clock}),proof={authMethod:'google',issuer:'https://accounts.google.com',subject:'one',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW};
 const web=await sessions.issue({proof,clientKind:'web'});
 const first=new FirstPasskeyEnrollment(db,{clock}),webGrant=await first.issue({ownerId:'owner',deviceId:web.deviceId,generation:0,issuer:'https://accounts.google.com',subject:'one',verifiedAt:NOW});
 assert.ok(webGrant);
 const desktopService=new NativeSessionService(db,{clock,profile:DESKTOP_PROFILE,cipher:new CodeCipher({keys:new Map([['k1',GRANT_KEY]]),activeKeyId:'k1'})});
 const signin=async()=>{const m=await desktopService.mint({sourceDeviceId:web.deviceId,challenge:await pkceChallenge(verifier),redirectUri:REDIR});return desktopService.exchange({code:m.code,verifier,redirectUri:REDIR,renewalKey:await renewalKey()});};
 const ex=await signin();
 assert.ok(ex?.access&&ex.enrollGrant&&ex.deviceId,'desktop sign-in carries the grant');
 const keys=new DurableDeviceKeys(db,{clock});
 const mk=(profile,kind)=>createDeviceKeyHttp({db,sessions,enrollment:new GoogleDeviceEnrollment(db,{clock,kind}),keys,clock,profile});
 const call=(op,body,{token=ex.access,headers={}}={})=>mk(DEVICE_KEY_PROFILES.desktop,'desktop').fetch(new Request(API+'/auth/desktop/device-key/'+op,{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{}),...headers},body:JSON.stringify(body)}),{clientAddress:'2.2.2.2'});
 const acall=(op,body,{token,headers={}}={})=>mk(DEVICE_KEY_PROFILES.android,'android').fetch(new Request(API+'/v1/manage/device-key/'+op,{method:'POST',headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{}),...headers},body:JSON.stringify(body)}),{clientAddress:'2.2.2.2'});
 const count=(q,...p)=>db.sqlite.prepare(q).get(...p).n;
 return{db,sessions,proof,web,first,signin,ex,call,acall,count,clock};
}
test('profile and kind validation: only the two frozen profiles, enrollment kind must match',async()=>{
 const db=database();
 assert.throws(()=>new GoogleDeviceEnrollment(db,{kind:'web'}),TypeError);
 assert.throws(()=>new GoogleDeviceEnrollment(db,{kind:'extension'}),TypeError);
 assert.equal(new GoogleDeviceEnrollment(db).kind,'android');
 assert.equal(new GoogleDeviceEnrollment(db,{kind:'desktop'}).kind,'desktop');
 assert.ok(Object.isFrozen(DEVICE_KEY_PROFILES)&&Object.isFrozen(DEVICE_KEY_PROFILES.android)&&Object.isFrozen(DEVICE_KEY_PROFILES.desktop));
 const sessions=new DeviceSessionService(db,{}),keys=new DurableDeviceKeys(db,{});
 assert.throws(()=>createDeviceKeyHttp({db,sessions,enrollment:new GoogleDeviceEnrollment(db,{kind:'desktop'}),keys,profile:{...DEVICE_KEY_PROFILES.desktop}}),TypeError,'caller-built profile refused');
 assert.throws(()=>createDeviceKeyHttp({db,sessions,enrollment:new GoogleDeviceEnrollment(db),keys,profile:DEVICE_KEY_PROFILES.desktop}),TypeError,'kind mismatch refused');
 assert.throws(()=>createDeviceKeyHttp({db,sessions,enrollment:new GoogleDeviceEnrollment(db,{kind:'desktop'}),keys,profile:DEVICE_KEY_PROFILES.android}),TypeError,'kind mismatch refused');
 createDeviceKeyHttp({db,sessions,enrollment:new GoogleDeviceEnrollment(db),keys}); // default: android profile
 createDeviceKeyHttp({db,sessions,enrollment:new GoogleDeviceEnrollment(db,{kind:'desktop'}),keys,profile:DEVICE_KEY_PROFILES.desktop});
 db.sqlite.close();
});
test('desktop HTTP end to end: begin, finish, exact receipt replay, status, adopt',async()=>{
 const f=await fx(),k=await ecKey(),digest=await hashText(JSON.stringify(k.jwk));
 const b=await f.call('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant}),bj=await b.json();
 assert.equal(b.status,200);assert.equal(b.headers.get('cache-control'),'no-store');assert.deepEqual(Object.keys(bj).sort(),['challenge','token']);
 assert.deepEqual(Object.keys(bj.challenge).sort(),['actionDigest','challenge','expiresAt','generation','keyId','ownerId','purpose']);
 const sig=await sign(k,bj.challenge),fin=await f.call('enroll-finish',{grant:f.ex.enrollGrant,token:bj.token,signature:sig}),fj=await fin.json();
 assert.equal(fin.status,200);assert.deepEqual(fj,{status:'enrolled',keyId:bj.challenge.keyId});
 const replay=await f.call('enroll-finish',{grant:f.ex.enrollGrant,token:bj.token,signature:sig});
 assert.equal(replay.status,200);assert.deepEqual(await replay.json(),fj); // exact stored receipt, no new proof
 assert.deepEqual(await (await f.call('enroll-status',{digest})).json(),{status:'enrolled',keyId:fj.keyId});
 assert.deepEqual(await (await f.call('enroll-status',{digest:'0'.repeat(64)})).json(),{status:'absent'});
 const ab=await f.call('adopt-begin',{digest}),abj=await ab.json();assert.equal(ab.status,200);assert.deepEqual(Object.keys(abj).sort(),['challenge','token']);
 const af=await f.call('adopt-finish',{digest,token:abj.token,signature:await sign(k,abj.challenge)});
 assert.equal(af.status,200);assert.deepEqual(await af.json(),{status:'enrolled',keyId:fj.keyId});
});
test('cross-kind, web and extension tokens never authenticate on either mount',async()=>{
 const f=await fx(),k=await ecKey(),digest='0'.repeat(64);
 const androidSess=await f.sessions.issue({proof:f.proof,clientKind:'android'});
 const extSess=await f.sessions.issue({proof:f.proof,clientKind:'extension'});
 assert.equal((await f.acall('enroll-status',{digest},{token:f.ex.access})).status,401,'desktop token on the android mount');
 assert.equal((await f.call('enroll-status',{digest},{token:androidSess.access})).status,401,'android token on the desktop mount');
 assert.equal((await f.acall('enroll-status',{digest},{token:androidSess.access})).status,200,'control: android token on the android mount');
 assert.equal((await f.call('enroll-status',{digest})).status,200,'control: desktop token on the desktop mount');
 assert.equal((await f.call('enroll-status',{digest},{token:f.web.access})).status,401,'web token on the desktop mount');
 assert.equal((await f.call('enroll-status',{digest},{token:extSess.access})).status,401,'extension token on the desktop mount');
 assert.equal((await f.acall('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant},{token:f.ex.access})).status,401,'desktop token cannot enroll through the android mount');
});
test('any Origin header is refused on the desktop mount; absence is required',async()=>{
 const f=await fx(),k=await ecKey();
 for(const origin of [APP,'https://evil.test','null'])assert.equal((await f.call('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant},{headers:{Origin:origin}})).status,403,origin);
 assert.equal((await f.call('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant})).status,200,'no Origin begins');
});
test('a grant bound to another device or carried for another kind never begins; unknown grant is the same opaque refusal',async()=>{
 const f=await fx(),k=await ecKey();
 // Grant bound to a second desktop device (its own live session exists): device binding fails.
 const ex2=await f.signin();assert.ok(ex2?.access);
 const g2=await f.first.issue({ownerId:'owner',deviceId:ex2.deviceId,generation:0,issuer:'https://accounts.google.com',subject:'one',verifiedAt:NOW});assert.ok(g2);
 assert.equal((await f.call('enroll-begin',{publicJwk:k.jwk,grant:g2.token})).status,409,'other desktop device grant');
 // Grant bound to a live android device, presented on the desktop mount: kind/device binding fails.
 const androidSess=await f.sessions.issue({proof:f.proof,clientKind:'android'});
 const gA=await f.first.issue({ownerId:'owner',deviceId:androidSess.deviceId,generation:0,issuer:'https://accounts.google.com',subject:'one',verifiedAt:NOW});assert.ok(gA);
 assert.equal((await f.call('enroll-begin',{publicJwk:k.jwk,grant:gA.token})).status,409,'android-device grant on the desktop mount');
 const r=await f.call('enroll-begin',{publicJwk:k.jwk,grant:'otpda_'+'B'.repeat(55)});
 assert.equal(r.status,409);assert.deepEqual(await r.json(),{error:'unavailable'});
 assert.equal((await f.call('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant})).status,200,'control: own desktop grant begins');
});
test('provider revocation, session revocation or security generation change between begin and finish rolls the whole batch back (service level)',async()=>{
 for(const a of ['link','generation','session']){
  const f=await fx(),k=await ecKey(),svc=new GoogleDeviceEnrollment(f.db,{clock:f.clock,kind:'desktop'}),user={ownerId:'owner',deviceId:f.ex.deviceId,generation:0};
  const b=await svc.begin({user,publicJwk:k.jwk,grant:f.ex.enrollGrant});assert.ok(b,a+': desktop begin');
  const sig=await sign(k,b.challenge);
  f.db.sqlite.prepare({link:'UPDATE provider_identities SET revoked_at=1',generation:'UPDATE account_security SET generation=1',session:'UPDATE device_sessions SET revoked_at=1'}[a]).run();
  assert.equal(await svc.finish({user,grant:f.ex.enrollGrant,token:b.token,signature:sig}),undefined,a);
  assert.equal(f.count('SELECT count(*) n FROM google_enrollment_grants WHERE consumed_at IS NOT NULL AND device_id=?',f.ex.deviceId),0,a+': desktop grant unconsumed');
  assert.equal(f.count('SELECT count(*) n FROM durable_device_keys'),0,a);
  assert.equal(f.count('SELECT count(*) n FROM durable_device_challenges WHERE consumed_at IS NOT NULL'),0,a);
  assert.equal(f.count('SELECT count(*) n FROM device_key_receipts'),0,a);
 }
});
test('the same mutations fail closed over HTTP: the dying session is a 401 and nothing commits',async()=>{
 for(const a of ['link','generation','session']){
  const f=await fx(),k=await ecKey(),bj=await (await f.call('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant})).json(),sig=await sign(k,bj.challenge);
  f.db.sqlite.prepare({link:'UPDATE provider_identities SET revoked_at=1',generation:'UPDATE account_security SET generation=1',session:'UPDATE device_sessions SET revoked_at=1'}[a]).run();
  const r=await f.call('enroll-finish',{grant:f.ex.enrollGrant,token:bj.token,signature:sig});
  assert.equal(r.status,401,a);assert.deepEqual(await r.json(),{error:'unauthorized'});
  assert.equal(f.count('SELECT count(*) n FROM google_enrollment_grants WHERE consumed_at IS NOT NULL AND device_id=?',f.ex.deviceId),0,a+': desktop grant unconsumed');
  assert.equal(f.count('SELECT count(*) n FROM durable_device_keys'),0,a);
  assert.equal(f.count('SELECT count(*) n FROM device_key_receipts'),0,a);
 }
});
test('unknown challenge or grant is opaque; receipt replay never needs a new proof and never crosses grants',async()=>{
 const f=await fx(),k=await ecKey(),bj=await (await f.call('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant})).json(),sig=await sign(k,bj.challenge);
 const unk=await f.call('enroll-finish',{grant:f.ex.enrollGrant,token:'otpda_'+'C'.repeat(55),signature:sig});
 assert.equal(unk.status,409);assert.deepEqual(await unk.json(),{error:'unavailable'});
 const fin=await f.call('enroll-finish',{grant:f.ex.enrollGrant,token:bj.token,signature:sig}),fj=await fin.json();assert.equal(fin.status,200);
 const bad=await f.call('enroll-finish',{grant:f.ex.enrollGrant,token:bj.token,signature:'A'.repeat(86)});
 assert.equal(bad.status,200);assert.deepEqual(await bad.json(),fj,'replay serves the stored receipt without a valid signature');
 const cross=await f.call('enroll-finish',{grant:'otpda_'+'A'.repeat(55),token:bj.token,signature:sig});
 assert.equal(cross.status,409);assert.deepEqual(await cross.json(),{error:'unavailable'},'a different grant binding never replays the receipt');
});
test('identity runtime mounts the desktop routes with no native configuration, keeps the android paths, and refuses cross-kind at runtime',async()=>{
 const f=await fx(),key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const app=createIdentityRuntime({db:f.db,keys:new Map([['test',key]]),activeKeyId:'test',trustedRequestKey:()=>'192.0.2.1',clock:f.clock});
 try{
  const rcall=(op,body,headers={})=>app.fetch(new Request(API+'/auth/desktop/device-key/'+op,{method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)}));
  for(const op of ['enroll-begin','enroll-finish','enroll-status','adopt-begin','adopt-finish'])assert.equal((await rcall(op,{})).status,401,op+': routed, desktop bearer required');
  assert.equal((await rcall('nope',{})).status,404,'unknown desktop-key path');
  const k=await ecKey(),digest=await hashText(JSON.stringify(k.jwk)),auth={Authorization:'Bearer '+f.ex.access};
  const bj=await (await rcall('enroll-begin',{publicJwk:k.jwk,grant:f.ex.enrollGrant},auth)).json();
  const fin=await rcall('enroll-finish',{grant:f.ex.enrollGrant,token:bj.token,signature:await sign(k,bj.challenge)},auth);
  assert.equal(fin.status,200,'real begin/finish through the runtime mount');
  assert.deepEqual(await (await rcall('enroll-status',{digest},auth)).json(),{status:'enrolled',keyId:bj.challenge.keyId});
  const androidSess=await f.sessions.issue({proof:f.proof,clientKind:'android'});
  assert.equal((await rcall('enroll-status',{digest},{Authorization:'Bearer '+androidSess.access})).status,401,'android bearer refused on the mounted desktop route');
  const a=await app.fetch(new Request(API+'/v1/manage/device-key/enroll-begin',{method:'POST',headers:{'content-type':'application/json'},body:'{}'}));
  assert.equal(a.status,401,'android mount unchanged');
  await app.cleanup();
 }finally{f.db.sqlite.close();}
});
