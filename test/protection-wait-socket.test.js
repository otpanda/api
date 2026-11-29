import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { PasskeySignupService } from '../src/passkey-signup.js';
import { AccountIdentityService } from '../src/account-identity.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { NativeSessionService } from '../src/native-sessions.js';
import { NativeGoogle } from '../src/native-google.js';
import { createNativeHttp } from '../src/native-http.js';
import { createGoogleProtectionHttp } from '../src/google-protection-http.js';
import { createExtraVerificationHttp } from '../src/extra-verification-http.js';
import { ExtraVerification, ACTION } from '../src/extra-verification.js';
import { hashText } from '../src/sessions.js';
import { authenticator } from './passkey-fixture.js';
import { base64urlEncode } from '../src/tokens.js';
const NOW=1_800_000_000_000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',AUD='123-abc.apps.googleusercontent.com',enc=u=>base64urlEncode(new Uint8Array(u)),te=s=>new TextEncoder().encode(s);
const rsa=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
const jwk=await crypto.subtle.exportKey('jwk',rsa.publicKey),getKey=async kid=>kid==='k1'?jwk:undefined;
async function idToken(nonce){const h=enc(te(JSON.stringify({alg:'RS256',kid:'k1',typ:'JWT'}))),c=enc(te(JSON.stringify({iss:'https://accounts.google.com',aud:AUD,sub:'sub-1',email:'a@example.com',email_verified:true,nonce,iat:Math.floor(NOW/1000),exp:Math.floor(NOW/1000)+3600}))),sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',rsa.privateKey,te(h+'.'+c));return h+'.'+c+'.'+enc(sig);}
async function newKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);return enc(await crypto.subtle.exportKey('raw',k.publicKey));}
const upgrade=(url,protocols,extra={})=>new Request(url,{method:'GET',headers:{Upgrade:'websocket','Sec-WebSocket-Protocol':protocols,...extra}});
async function fixture({connect=true,notify}={}){
 const db=database();let now=NOW;const clock=()=>now;
 const identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock});
 const {token}=await identity.issueEmailChallenge({purpose:'signup-email',email:'a@example.com'});
 const c=await signup.begin({email:'a@example.com',emailToken:token,binding:'binding'}),a=authenticator();
 const account=await signup.finish({token:c.token,binding:'binding',response:a.registration({expected:c.options.challenge})});
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('g1',?,'google','https://accounts.google.com','sub-1','a@example.com',?)").run(account.ownerId,NOW);
 const sessions=new DeviceSessionService(db,{clock}),ev=new ExtraVerification(db,{clock}),native=new NativeSessionService(db,{clock});
 const connected=[];
 const google=new NativeGoogle(db,{native,audiences:[AUD],getKey,clock,notify});
 const http=createNativeHttp({sessions,native,db,google,clock,connect:connect?(info,request)=>{connected.push({info,origin:request.headers.get('origin')});return new Response(null,{status:204});}:undefined});
 const credentialId=db.sqlite.prepare('SELECT credential_id c FROM passkey_credentials').get().c;
 const proof={ownerId:account.ownerId,generation:account.generation,verifiedAt:NOW,purpose:'authenticate',authMethod:'google',issuer:'https://accounts.google.com',subject:'sub-1'};
 const old=await sessions.issue({proof,clientKind:'web',browserBindingDigest:'3'.repeat(64)});
 assert.ok(await ev.enable({proof:{ownerId:account.ownerId,credentialId,generation:account.generation,verifiedAt:now,purpose:'step-up',actionDigest:await hashText(ACTION.enable)},warningAccepted:true}));
 now=NOW+1000;
 let ip=0;const addr=()=>'1.1.1.'+(ip++%200);
 const post=(p,b,a)=>http.fetch(new Request(API+p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}),{clientAddress:a??addr()});
 const start=async key=>{const r=await http.fetch(new Request(API+'/auth/native/google/begin',{method:'POST',headers:{'Content-Type':'application/json'}}),{clientAddress:'9.9.9.'+(ip++%200)});const b=await r.json();return post('/auth/native/google/complete',{id_token:await idToken(b.nonce),renewal_key:key,remember:true,verify:true});};
 const wait=(protocols,extra,a)=>http.fetch(upgrade(API+'/auth/native/google/verify/wait',protocols,extra),{clientAddress:a??addr()});
 return{old,db,ev,sessions,http,post,start,wait,connected,google,owner:account.ownerId,gen:account.generation,setNow:v=>now=v,U:{ownerId:account.ownerId,deviceId:old.deviceId,generation:account.generation}};
}
const ticketOf=async(f,key,pending)=>{const r=await f.post('/auth/native/google/verify/wait-ticket',{pending,renewal_key:key});return{r,b:r.status===200?await r.clone().json():undefined};};
test('native requester socket: ticket needs the install key, redeems once, no Origin, closes by the pending deadline',async()=>{
 const f=await fixture(),key=await newKey(),b=await (await f.start(key)).json();
 const t=await ticketOf(f,key,b.pending);assert.equal(t.r.status,200);assert.match(t.b.ticket,/^pw1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{43}$/);
 assert.ok(t.b.close_at<=NOW+1000+300_000&&t.b.close_at>NOW+1000);assert.equal(t.b.server_time,NOW+1000);
 assert.equal((await ticketOf(f,await newKey(),b.pending)).r.status,401,'another install cannot mint');
 assert.equal((await ticketOf(f,key,'otpda_'+'A'.repeat(55))).r.status,401,'unknown pending');
 const bad=await f.wait('otpanda.v1, pw1.'+'A'.repeat(16)+'.'+'B'.repeat(43));assert.equal(bad.status,401);
 assert.equal((await f.wait('otpanda.v1',undefined)).status,400);
 assert.equal((await f.wait('other, '+t.b.ticket)).status,400);
 assert.equal((await f.wait('otpanda.v1, '+t.b.ticket,{Origin:'https://evil.test'})).status,403,'a browser origin is refused');
 assert.equal(f.connected.length,0);
 const up=await f.wait('otpanda.v1, '+t.b.ticket);assert.equal(up.status,204);
 assert.equal(f.connected.length,1);assert.equal(f.connected[0].info.closeAt,t.b.close_at);assert.ok(f.connected[0].info.pendingId);
 assert.equal((await f.wait('otpanda.v1, '+t.b.ticket)).status,401,'one use');
 assert.equal((await f.http.fetch(new Request(API+'/auth/native/google/verify/wait',{method:'GET'}),{clientAddress:'5.5.5.5'})).status,405,'not an upgrade');
 f.db.sqlite.close();
});
test('native requester socket: at most 4 live tickets per pending; none after the decision; a ticket for a decided pending is refused',async()=>{
 const f=await fixture(),key=await newKey(),b=await (await f.start(key)).json(),tickets=[];
 for(let i=0;i<4;i++){const t=await ticketOf(f,key,b.pending);assert.equal(t.r.status,200);tickets.push(t.b.ticket);}
 assert.equal((await ticketOf(f,key,b.pending)).r.status,401,'fifth live ticket');
 const s=await (await f.post('/auth/native/google/verify/status',{pending:b.pending,renewal_key:key})).json(),l=(await f.ev.listForClient(f.U))[0];
 assert.equal(await f.ev.decideWithNumber({...f.U,pendingId:l.pendingId,number:s.number}),'approved');
 assert.equal((await f.wait('otpanda.v1, '+tickets[0])).status,401,'decided pending: socket refused');
 assert.equal((await ticketOf(f,key,b.pending)).r.status,401,'no new ticket once decided');
 assert.equal(f.connected.length,0);f.db.sqlite.close();
});
test('native requester socket: expired ticket and expired pending refused; without a hub the routes do not exist',async()=>{
 const f=await fixture(),key=await newKey(),b=await (await f.start(key)).json(),t=await ticketOf(f,key,b.pending);
 f.setNow(NOW+1000+31_000);assert.equal((await f.wait('otpanda.v1, '+t.b.ticket)).status,401,'ticket ttl 30 s');
 f.setNow(NOW+1000+11*60_000);assert.equal((await ticketOf(f,key,b.pending)).r.status,401,'pending expired');
 f.db.sqlite.close();
 const g=await fixture({connect:false}),k2=await newKey(),b2=await (await g.start(k2)).json();
 assert.equal((await g.post('/auth/native/google/verify/wait-ticket',{pending:b2.pending,renewal_key:k2})).status,404);
 assert.equal((await g.wait('otpanda.v1, pw1.'+'A'.repeat(16)+'.'+'B'.repeat(43))).status,404);g.db.sqlite.close();
});
test('native Google: creation pokes the owner hub best-effort; a failing poke never fails the attempt',async()=>{
 const seen=[];const f=await fixture({notify:async o=>{seen.push(o);}}),b=await (await f.start(await newKey())).json();
 assert.equal(b.status,'verification_required');assert.deepEqual(seen,[f.owner]);f.db.sqlite.close();
 const g=await fixture({notify:async()=>{throw new Error('hub down');}}),r=await g.start(await newKey());assert.equal((await r.json()).status,'verification_required');g.db.sqlite.close();
});
test('native complete lost response: the identical replay returns only the device id, bound to this key and the consumed attempt',async()=>{
 const f=await fixture(),key=await newKey(),b=await (await f.start(key)).json();
 const s=await (await f.post('/auth/native/google/verify/status',{pending:b.pending,renewal_key:key})).json(),l=(await f.ev.listForClient(f.U))[0];
 assert.equal(await f.ev.decideWithNumber({...f.U,pendingId:l.pendingId,number:s.number}),'approved');
 const first=await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key}),d=await first.json();assert.equal(first.status,200);
 const replay=await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key}),r=await replay.json();
 assert.equal(replay.status,200);assert.deepEqual(r,{device_id:d.device_id,outcome:'existing'});assert.equal(r.access,undefined,'no secret is ever replayed');
 assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:await newKey()})).status,401,'another key gets nothing');
 assert.equal(f.db.sqlite.prepare('SELECT count(*) n FROM device_sessions WHERE client_kind=?').get('android').n,1,'no second device');
 await f.sessions.revoke({ownerId:f.owner,deviceId:d.device_id});assert.equal((await f.post('/auth/native/google/verify/complete',{pending:b.pending,renewal_key:key})).status,401,'revoked device');
 f.db.sqlite.close();
 const g=await fixture(),k2=await newKey(),b2=await (await g.start(k2)).json(),s2=await (await g.post('/auth/native/google/verify/status',{pending:b2.pending,renewal_key:k2})).json(),l2=(await g.ev.listForClient(g.U))[0];
 await g.ev.decideWithNumber({...g.U,pendingId:l2.pendingId,number:s2.number});assert.equal((await g.post('/auth/native/google/verify/complete',{pending:b2.pending,renewal_key:k2})).status,200);
 g.setNow(NOW+1000+11*60_000);assert.equal((await g.post('/auth/native/google/verify/complete',{pending:b2.pending,renewal_key:k2})).status,401,'recovery window over');g.db.sqlite.close();
});
async function web(){
 const db=database();let now=NOW;const clock=()=>now;
 const identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock});
 const {token}=await identity.issueEmailChallenge({purpose:'signup-email',email:'a@example.com'});
 const c=await signup.begin({email:'a@example.com',emailToken:token,binding:'binding'}),a=authenticator();
 const account=await signup.finish({token:c.token,binding:'binding',response:a.registration({expected:c.options.challenge})});
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('g1',?,'google','https://accounts.google.com','sub-1','a@example.com',?)").run(account.ownerId,NOW);
 const ev=new ExtraVerification(db,{clock}),credentialId=db.sqlite.prepare('SELECT credential_id c FROM passkey_credentials').get().c;
 assert.ok(await ev.enable({proof:{ownerId:account.ownerId,credentialId,generation:account.generation,verifiedAt:now,purpose:'step-up',actionDigest:await hashText(ACTION.enable)},warningAccepted:true}));
 now=NOW+1000;
 const connected=[];let ip=0;
 const http=createGoogleProtectionHttp({db,service:ev,cipher:{},complete:async()=>new Response(null,{status:500}),clock,connect:(info,request)=>{connected.push(info);return new Response(null,{status:204});}});
 const pend=await ev.createPending({ownerId:account.ownerId,generation:account.generation,issuer:'https://accounts.google.com',subject:'sub-1',challenge:'A'.repeat(43),browserBindingDigest:'a'.repeat(64),remember:false,context:'x'});
 const ticket=(token=pend.token)=>http.fetch(new Request(API+'/auth/google/protection/wait-ticket',{method:'POST',headers:{'Content-Type':'application/json',Origin:APP,'X-OTPanda-Pending':token},body:'{}'}),{clientAddress:'2.2.2.'+(ip++%200)});
 const wait=(protocols,origin=APP)=>http.fetch(upgrade(API+'/auth/google/protection/wait',protocols,origin?{Origin:origin}:{}),{clientAddress:'3.3.3.'+(ip++%200)});
 return{db,ev,ticket,wait,connected,pend,owner:account.ownerId,gen:account.generation,setNow:v=>now=v,U:null};
}
test('web requester socket: ticket needs the pending token, redeems once, Origin must be the app, content-free',async()=>{
 const w=await web();
 const bad=await w.ticket('otpda_'+'A'.repeat(55));assert.equal(bad.status,403);
 const r=await w.ticket(),t=await r.json();assert.equal(r.status,200);assert.match(t.ticket,/^pw1\./);assert.equal(r.headers.get('cache-control'),'no-store');
 assert.equal((await w.wait('otpanda.v1, '+t.ticket,'https://evil.test')).status,403);
 assert.equal((await w.wait('otpanda.v1, '+t.ticket,null)).status,403,'a browser always sends Origin; absent is refused');
 assert.equal(w.connected.length,0);
 const up=await w.wait('otpanda.v1, '+t.ticket);assert.equal(up.status,204);assert.equal(w.connected[0].pendingId,w.pend.pendingId);assert.ok(w.connected[0].closeAt<=t.serverTime+300_000);
 assert.equal((await w.wait('otpanda.v1, '+t.ticket)).status,401);
 const noBody=await w.ticket().then(r=>r.json());
 assert.equal(await w.ev.cancel({ownerId:w.owner,generation:w.gen,pendingId:w.pend.pendingId}),true);
 assert.equal((await w.wait('otpanda.v1, '+noBody.ticket)).status,401,'canceled pending refuses the socket');
 assert.equal((await w.ticket()).status,403,'no ticket for a canceled pending');w.db.sqlite.close();
});
test('web requester socket: without a hub connect the routes are 404 (poll stays the only path)',async()=>{
 const db=database(),ev=new ExtraVerification(db,{clock:()=>NOW}),http=createGoogleProtectionHttp({db,service:ev,cipher:{},complete:async()=>new Response(null,{status:500}),clock:()=>NOW});
 const r=await http.fetch(new Request(API+'/auth/google/protection/wait-ticket',{method:'POST',headers:{'Content-Type':'application/json',Origin:APP,'X-OTPanda-Pending':'x'},body:'{}'}),{clientAddress:'1.2.3.4'});assert.equal(r.status,404);db.sqlite.close();
});
test('runtime wiring: approve, wrong number and deny deliver to the owner hub AND to protection-wait:<pendingId>; native creation pokes the owner hub',async()=>{
 const {createIdentityRuntime}=await import('../src/identity-runtime.js');
 const f=await fixture(),rooms=[];
 const yes={limit:async()=>({success:true})};
 const app=createIdentityRuntime({db:f.db,keys:new Map(),activeKeyId:'x',trustedRequestKey:()=>'192.0.2.1',clock:()=>NOW+1000,realtime:{limiter:yes,connect:async()=>new Response('ws'),deliver:async(room,msg)=>{rooms.push([room,JSON.stringify(msg)]);return true;}},native:{googleAudiences:[AUD],googleAuthorizedParties:[],googleGetKey:getKey,assetFingerprints:[]}});
 const old=f.old;
 const call=(action,value)=>app.fetch(new Request(API+'/v1/manage/security/'+action,{method:'POST',headers:{Origin:APP,Authorization:'Bearer '+old.access,'Content-Type':'application/json'},body:JSON.stringify(value)}),{waitUntil:()=>{}});
 const mk=async()=>{const key=await newKey(),b=await (await f.start(key)).json(),s=await (await f.post('/auth/native/google/verify/status',{pending:b.pending,renewal_key:key})).json(),l=(await f.ev.listForClient({ownerId:f.owner,deviceId:old.deviceId,generation:f.gen})).at(-1);return{b,s,l};};
 {const {s,l}=await mk();rooms.length=0;const r=await call('approve',{pendingId:l.pendingId,number:s.number});assert.equal(r.status,200);
  assert.ok(rooms.some(([room])=>room===f.owner),'owner hub');assert.ok(rooms.some(([room,m])=>room==='protection-wait:'+l.pendingId&&m==='{"v":1,"t":"changed"}'),'requester room, content-free');}
 {const {s,l}=await mk();rooms.length=0;const r=await call('approve',{pendingId:l.pendingId,number:l.choices.find(c=>c!==s.number)});assert.equal(r.status,403);
  assert.ok(rooms.some(([room])=>room==='protection-wait:'+l.pendingId),'wrong number wakes the requester');}
 {const {l}=await mk();rooms.length=0;const r=await call('deny',{pendingId:l.pendingId});assert.equal(r.status,200);assert.ok(rooms.some(([room])=>room==='protection-wait:'+l.pendingId),'deny wakes the requester');}
 f.db.sqlite.close();
});
test('public Worker edge: the native verify routes, the web protection wait routes and their methods are routable (and nothing else changed)',async()=>{
 const {createIdentityEdgeHost,isIdentityPath}=await import('../src/identity-edge-host.js');
 const yes={limit:async()=>({success:true})};let hits=[];
 const host=createIdentityEdgeHost({nativeApi:true,resolveTrustedIngress:()=>'192.0.2.1',edgeAddress:yes,edgeAuthGlobal:yes,edgeReadGlobal:yes,initialize:async()=>({fetch:async r=>{hits.push(new URL(r.url).pathname+' '+r.method);return new Response(null,{status:204});}})});
 for(const p of ['/auth/native/google/verify/status','/auth/native/google/verify/complete','/auth/native/google/verify/wait-ticket','/auth/native/google/verify/wait','/auth/google/protection/wait-ticket','/auth/google/protection/wait'])assert.ok(isIdentityPath(p),p);
 const nat=(p,m)=>host.fetch(new Request(API+p,{method:m,headers:m==='GET'?{Upgrade:'websocket'}:{'Content-Type':'application/json'},...(m==='POST'?{body:'{}'}:{})}));
 for(const p of ['status','complete','wait-ticket'])assert.equal((await nat('/auth/native/google/verify/'+p,'POST')).status,204,p);
 assert.equal((await nat('/auth/native/google/verify/wait','GET')).status,204);
 assert.equal((await nat('/auth/native/google/verify/wait','POST')).status,405);assert.equal((await nat('/auth/native/google/verify/status','GET')).status,405);
 const web=(p,m)=>host.fetch(new Request(API+p,{method:m,headers:{Origin:APP,...(m==='GET'?{Upgrade:'websocket'}:{'Content-Type':'application/json'})},...(m==='POST'?{body:'{}'}:{})}));
 assert.equal((await web('/auth/google/protection/wait-ticket','POST')).status,204);assert.equal((await web('/auth/google/protection/wait','GET')).status,204);
 assert.equal((await web('/auth/google/protection/wait','POST')).status,405);assert.equal((await web('/auth/google/protection/wait-ticket','GET')).status,405);
 assert.equal(hits.length,6);
 const off=createIdentityEdgeHost({nativeApi:false,resolveTrustedIngress:()=>'192.0.2.1',edgeAddress:yes,edgeAuthGlobal:yes,edgeReadGlobal:yes,initialize:async()=>({fetch:async()=>new Response(null,{status:204})})});
 assert.equal((await off.fetch(new Request(API+'/auth/native/google/verify/wait',{headers:{Upgrade:'websocket'}}))).status,404,'native disabled: not found');
});
