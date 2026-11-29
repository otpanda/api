import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { PasskeySignupService } from '../src/passkey-signup.js';
import { AccountIdentityService } from '../src/account-identity.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { NativeSessionService } from '../src/native-sessions.js';
import { NativeGoogle } from '../src/native-google.js';
import { createNativeHttp } from '../src/native-http.js';
import { ExtraVerification, ACTION, MAX_PENDING } from '../src/extra-verification.js';
import { hashText } from '../src/sessions.js';
import { authenticator } from './passkey-fixture.js';
import { base64urlEncode } from '../src/tokens.js';
const NOW=1_800_000_000_000,API='https://otpanda-api.abrahammurciano.workers.dev',AUD='123-abc.apps.googleusercontent.com',enc=u=>base64urlEncode(new Uint8Array(u)),te=s=>new TextEncoder().encode(s);
const rsa=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
const jwk=await crypto.subtle.exportKey('jwk',rsa.publicKey),getKey=async kid=>kid==='k1'?jwk:undefined;
async function idToken(nonce){const h=enc(te(JSON.stringify({alg:'RS256',kid:'k1',typ:'JWT'}))),c=enc(te(JSON.stringify({iss:'https://accounts.google.com',aud:AUD,sub:'sub-1',email:'a@example.com',email_verified:true,nonce,iat:Math.floor(NOW/1000),exp:Math.floor(NOW/1000)+600})));return h+'.'+c+'.'+enc(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',rsa.privateKey,te(h+'.'+c)));}
async function newKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);return enc(await crypto.subtle.exportKey('raw',k.publicKey));}
async function fixture(){
 const db=database();let now=NOW;const clock=()=>now;
 const identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock});
 const {token}=await identity.issueEmailChallenge({purpose:'signup-email',email:'a@example.com'});
 const c=await signup.begin({email:'a@example.com',emailToken:token,binding:'binding'}),a=authenticator();
 const account=await signup.finish({token:c.token,binding:'binding',response:a.registration({expected:c.options.challenge})});
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('g1',?,'google','https://accounts.google.com','sub-1','a@example.com',?)").run(account.ownerId,NOW);
 const sessions=new DeviceSessionService(db,{clock}),ev=new ExtraVerification(db,{clock}),native=new NativeSessionService(db,{clock});
 const google=new NativeGoogle(db,{native,audiences:[AUD],getKey,clock}),http=createNativeHttp({sessions,native,db,google,clock});
 const credentialId=db.sqlite.prepare('SELECT credential_id c FROM passkey_credentials').get().c;
 const proof={ownerId:account.ownerId,generation:account.generation,verifiedAt:NOW,purpose:'authenticate',authMethod:'google',issuer:'https://accounts.google.com',subject:'sub-1'};
 const old=await sessions.issue({proof,clientKind:'web',browserBindingDigest:'3'.repeat(64)});
 assert.ok(await ev.enable({proof:{ownerId:account.ownerId,credentialId,generation:account.generation,verifiedAt:now,purpose:'step-up',actionDigest:await hashText(ACTION.enable)},warningAccepted:true}));
 now=NOW+1000;
 let ip=0;const post=(p,b,addr)=>http.fetch(new Request(API+p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}),{clientAddress:addr??'1.1.1.'+(ip++%200)});
 const start=async(key,verify=true)=>{const r=await http.fetch(new Request(API+'/auth/native/google/begin',{method:'POST',headers:{'Content-Type':'application/json'}}),{clientAddress:'9.9.9.'+(ip++%200)});const b=await r.json();return post('/auth/native/google/complete',{id_token:await idToken(b.nonce),renewal_key:key,...(verify?{verify:true}:{})});};
 return{db,sessions,ev,old,post,start,http,owner:account.ownerId,gen:account.generation,setNow:v=>now=v,U:{ownerId:account.ownerId,deviceId:old.deviceId,generation:account.generation}};
}
test('native Google on a protected owner: pending, number, approve by number, one completion; replay and wrong key refused',async()=>{
 const f=await fixture(),key=await newKey(),r=await f.start(key),b=await r.json();
 assert.equal(r.status,200);assert.equal(b.status,'verification_required');assert.ok(b.pending);assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM device_sessions WHERE client_kind=?').get('android').n,0);
 const st=async(k=key,p=b.pending)=>(await f.post('/auth/native/google/verify/status',{pending:p,renewal_key:k})).json();
 const s1=await st();assert.equal(s1.status,'waiting');assert.match(s1.number,/^[1-9][0-9]$/);
 assert.equal((await st(await newKey())).number,undefined,'another install key gets nothing');
 assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key})).status,409,'not approved yet');
 const list=await f.ev.listForClient(f.U);assert.equal(list.length,1);assert.ok(list[0].choices.includes(s1.number));
 assert.equal(await f.ev.decideWithNumber({...f.U,pendingId:list[0].pendingId,number:s1.number}),'approved');
 assert.equal((await st()).status,'approved');
 assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:await newKey()})).status,401,'wrong key');
 const done=await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key}),d=await done.json();
 assert.equal(done.status,200);assert.equal((await f.sessions.authenticate(d.access)).clientKind,'android');
 {const rp=await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key});assert.equal(rp.status,200,'lost-response recovery: same key only');assert.deepEqual(await rp.json(),{device_id:d.device_id,outcome:'existing'});}
 assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:await newKey()})).status,401,'replay with another key');
 assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM device_sessions WHERE client_kind=?').get('android').n,1);f.db.sqlite.close();
});
test('native Google: wrong number is terminal; deny is terminal; unapproved or expired never completes; approver revoked after approval fails at issuance',async()=>{
 const f=await fixture();
 const mk=async()=>{const key=await newKey(),b=await (await f.start(key)).json();const s=await (await f.post('/auth/native/google/verify/status',{pending:b.pending,renewal_key:key})).json();const l=(await f.ev.listForClient(f.U)).at(-1);return{key,b,s,l};};
 {const {key,b,s,l}=await mk();const wrong=l.choices.find(c=>c!==s.number);assert.equal(await f.ev.decideWithNumber({...f.U,pendingId:l.pendingId,number:wrong}),'denied');
  assert.equal((await (await f.post('/auth/native/google/verify/status',{pending:b.pending,renewal_key:key})).json()).status,'denied');
  assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key})).status,401);
  assert.equal(await f.ev.decideWithNumber({...f.U,pendingId:l.pendingId,number:s.number}),undefined,'right number after a wrong one');}
 {const {key,b,l}=await mk();assert.equal(await f.ev.cancel({ownerId:f.owner,generation:f.gen,pendingId:l.pendingId}),true);assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key})).status,401);}
 {const {key,b,s,l}=await mk();f.setNow(NOW+1000+11*60_000);assert.equal(await f.ev.decideWithNumber({...f.U,pendingId:l.pendingId,number:s.number}),undefined,'expired');assert.equal((await (await f.post('/auth/native/google/verify/status',{pending:b.pending,renewal_key:key})).json()).status,'expired');f.setNow(NOW+1000);}
 {const {key,b,s,l}=await mk();assert.equal(await f.ev.decideWithNumber({...f.U,pendingId:l.pendingId,number:s.number}),'approved');await f.sessions.revoke({ownerId:f.owner,deviceId:f.old.deviceId});assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key})).status,401,'approver revoked before completion');}
 f.db.sqlite.close();
});
test('old native clients (no verify flag) still get 409 browser_required and no pending is created',async()=>{
 const f=await fixture(),r=await f.start(await newKey(),false);assert.equal(r.status,409);assert.equal((await r.json()).error,'browser_required');
 assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM pending_logins').get().n,0);
 assert.equal((await f.post('/auth/native/google/complete',{id_token:'x',renewal_key:await newKey(),verify:false})).status,400,'verify must be literally true when present');f.db.sqlite.close();
});
test('native Google: MAX_PENDING bounds abuse; the sixth attempt gets browser_required and creates nothing',async()=>{
 const f=await fixture();let n=0;for(let i=0;i<MAX_PENDING;i++){const b=await (await f.start(await newKey())).json();if(b.status==='verification_required')n++;}
 assert.equal(n,MAX_PENDING);const r=await f.start(await newKey());assert.equal(r.status,409);
 assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM pending_logins').get().n,MAX_PENDING);f.db.sqlite.close();
});
test('native Google verify routes: 30 requests per address then 429; malformed bodies 400; no Origin allowed',async()=>{
 const f=await fixture(),key=await newKey();let last;for(let i=0;i<31;i++)last=await f.post('/auth/native/google/verify/status',{pending:'x',renewal_key:key},'8.8.8.8');
 assert.equal(last.status,429);
 assert.equal((await f.post('/auth/native/google/verify/status',{pending:5,renewal_key:key})).status,400);
 const o=await f.http.fetch(new Request(API+'/auth/native/google/verify/status',{method:'POST',headers:{'Content-Type':'application/json',Origin:'https://evil.test'},body:'{}'}),{clientAddress:'7.7.7.7'});assert.equal(o.status,403);f.db.sqlite.close();
});
