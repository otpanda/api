import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { NativeSessionService } from '../src/native-sessions.js';
import { NativeGoogle,verifyGoogleIdToken } from '../src/native-google.js';
import { createNativeHttp } from '../src/native-http.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { base64urlEncode } from '../src/tokens.js';
import { SeedSync } from '../src/seed-sync.js';
import { SeedCipher } from '../src/seed-cipher.js';
import { seedSyncProofMessage } from '../src/seed-sync-proof.js';
const NOW=1_800_000_000_000,API='https://otpanda-api.abrahammurciano.workers.dev',AUD='123-abc.apps.googleusercontent.com',enc=u=>base64urlEncode(new Uint8Array(u)),te=s=>new TextEncoder().encode(s);
const rsa=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
const jwk=await crypto.subtle.exportKey('jwk',rsa.publicKey),getKey=async kid=>kid==='k1'?jwk:undefined;
async function idToken(over={},{kid='k1',alg='RS256',key=rsa.privateKey}={}){
 const h=enc(te(JSON.stringify({alg,kid,typ:'JWT'}))),c=enc(te(JSON.stringify({iss:'https://accounts.google.com',aud:AUD,sub:'g-sub-1',email:'g@gmail.com',email_verified:true,iat:Math.floor(NOW/1000),exp:Math.floor(NOW/1000)+600,...over})));
 const sig=enc(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,te(h+'.'+c)));return h+'.'+c+'.'+sig;
}
async function newKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);return enc(await crypto.subtle.exportKey('raw',k.publicKey));}
async function fixture(audiences=[AUD]){
 const db=database();let now=NOW;const clock=()=>now,native=new NativeSessionService(db,{clock}),google=new NativeGoogle(db,{native,audiences,getKey,clock}),sessions=new DeviceSessionService(db,{clock});
 const http=createNativeHttp({sessions,native,db,google,clock}),post=(p,b)=>http.fetch(new Request(API+p,{method:'POST',headers:{'Content-Type':'application/json'},body:typeof b==='string'?b:JSON.stringify(b)}),{clientAddress:'1.1.1.1'});
 return{db,native,google,sessions,http,post,setNow:v=>now=v,q:(s,...p)=>db.sqlite.prepare(s).get(...p)};
}

const hex16=()=>[...crypto.getRandomValues(new Uint8Array(16))].map(b=>b.toString(16).padStart(2,'0')).join('');
async function deviceKey(){const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),j=await crypto.subtle.exportKey('jwk',kp.publicKey);const secret=base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),secretHash=base64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(secret))));return {kp,jwk:{kty:j.kty,crv:j.crv,x:j.x,y:j.y},installId:'i'.repeat(22),keyId:hex16(),secret,secretHash};}
const body=k=>({secretHash:k.secretHash});
// An account with a passkey AND a linked Google identity: the mixed path.
async function mixed(){
 const f=await fixture();
 f.db.sqlite.exec("INSERT INTO accounts(owner_id,created_at) VALUES('o1',0);INSERT INTO account_emails(owner_id,email,verified_at,updated_at) VALUES('o1','g@gmail.com',0,0);INSERT INTO account_security(owner_id) VALUES('o1');INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('i1','o1','google','https://accounts.google.com','g-sub-1','g@gmail.com',0)");
 f.db.sqlite.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)').run('cred','o1',new Uint8Array([1]),0,'[]','singleDevice',0,NOW);
 f.signIn=async over=>{const b=await (await f.post('/auth/native/google/begin','')).json();return f.post('/auth/native/google/complete',{id_token:await idToken({nonce:b.nonce}),renewal_key:await newKey(),...over});};
 const cipher=new SeedCipher({keys:new Map([['t',await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])]]),activeKeyId:'t'});
 f.seed=new SeedSync({db:f.db,cipher,clock:()=>NOW});
 return f;
}
test('Google sign-in on a passkey account enrolls an offline-code key with one grant, no passkey, and the key dies with the session',async()=>{
 const f=await mixed(),k=await deviceKey(),r=await f.signIn({enroll:body(k)}),d=await r.json();
 assert.equal(r.status,200);assert.ok(d.seed_enroll_grant);assert.equal(d.enroll_grant,undefined,'no approver-key grant on a passkey account');
 const user={ownerId:'o1',deviceId:d.device_id,generation:0},a={user,installId:k.installId,keyId:k.keyId,publicJwk:k.jwk};
 assert.equal(await f.seed.enrollBeginWithGrant({...a,grant:d.seed_enroll_grant,secret:(await deviceKey()).secret}),undefined,'wrong secret');
 const c=await f.seed.enrollBeginWithGrant({...a,grant:d.seed_enroll_grant,secret:k.secret});assert.ok(c);
 assert.equal(await f.seed.enrollBeginWithGrant({...a,grant:d.seed_enroll_grant,secret:k.secret}),undefined,'single use');
 const sig=base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.kp.privateKey,seedSyncProofMessage('seed-sync-enroll',c.challenge))));
 assert.deepEqual(await f.seed.enrollFinish({user,token:c.token,signature:sig}),{keyId:k.keyId});
 const row=f.q('SELECT enrolled_device_id e,credential_id c,revoked_at r FROM seed_sync_keys WHERE key_id=?',k.keyId);
 assert.equal(row.e,d.device_id);assert.equal(row.c,null);assert.equal(row.r,null);
 assert.equal(f.q("SELECT count(*) n FROM seed_sync_notices WHERE key_id=? AND kind='enrolled'",k.keyId).n,1);
 assert.equal(f.q('SELECT count(*) n FROM durable_device_keys').n,0,'never an approver key');
 f.db.sqlite.prepare('UPDATE device_sessions SET revoked_at=? WHERE device_id=?').run(NOW+3,d.device_id);
 assert.equal(f.q('SELECT revoked_reason r FROM seed_sync_keys WHERE key_id=?',k.keyId).r,'remote');
 f.db.sqlite.close();});
test('Google sign-in: malformed key is a 400 with no session; no key means no grant; a protected owner gets no session and so no grant; the approver-key refusal is unchanged',async()=>{
 const f=await mixed(),k=await deviceKey();
 let r=await f.signIn({enroll:{secretHash:'short'}});assert.equal(r.status,400);assert.equal(f.q('SELECT count(*) n FROM device_sessions').n,0);
 r=await f.signIn({});assert.equal(r.status,200);assert.equal((await r.json()).seed_enroll_grant,undefined);assert.equal(f.q('SELECT count(*) n FROM seed_sync_signin_grants').n,0);
 f.db.sqlite.exec("DELETE FROM device_sessions");
 const cols=f.db.sqlite.prepare("PRAGMA table_info(new_device_verification)").all().map(c=>c.name),vals={owner_id:"'o1'"};for(const c of cols)if(!(c in vals))vals[c]=c.includes('at')?'0':(c==='enabled'?'1':"'x'");
 f.db.sqlite.exec(`INSERT INTO new_device_verification(${cols.join(',')}) VALUES(${cols.map(c=>vals[c]).join(',')})`);
 r=await f.signIn({enroll:body(k)});assert.equal(r.status,409,'extra verification still gates the session');assert.equal(f.q('SELECT count(*) n FROM seed_sync_signin_grants').n,0);
 f.db.sqlite.close();});
test('a Google grant cannot be spent by a passkey-signed session, and a passkey grant is unaffected by the null-credential branch',async()=>{
 const f=await mixed(),k=await deviceKey(),d=await (await f.signIn({enroll:body(k)})).json();
 f.db.sqlite.exec("UPDATE device_sessions SET provider_identity_id=NULL,credential_id='cred'");
 const c=await f.seed.enrollBeginWithGrant({user:{ownerId:'o1',deviceId:d.device_id,generation:0},installId:k.installId,keyId:k.keyId,publicJwk:k.jwk,grant:d.seed_enroll_grant,secret:k.secret});
 if(c){const sig=base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.kp.privateKey,seedSyncProofMessage('seed-sync-enroll',c.challenge))));
  assert.equal(await f.seed.enrollFinish({user:{ownerId:'o1',deviceId:d.device_id,generation:0},token:c.token,signature:sig}),undefined,'a null-credential grant never enrolls on a non-Google session');}
 assert.equal(f.q('SELECT count(*) n FROM seed_sync_keys').n,0);f.db.sqlite.close();});
test('a grant that cannot be written never blocks the sign-in: Google gets its session and just no offline grant',async()=>{
 const f=await mixed(),k=await deviceKey();
 f.db.sqlite.exec('DROP TABLE seed_sync_signin_grants');
 const r=await f.signIn({enroll:body(k)}),d=await r.json();
 assert.equal(r.status,200);assert.ok(d.access);assert.equal(d.seed_enroll_grant,undefined);
 assert.equal(f.q('SELECT count(*) n FROM device_sessions WHERE device_id=?',d.device_id).n,1);
 f.db.sqlite.close();});
