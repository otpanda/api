import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { database } from './sqlite-helper.js';
import { PasskeySignupService } from '../src/passkey-signup.js';
import { AccountIdentityService } from '../src/account-identity.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { pkceChallenge } from '../src/browser-exchanges.js';
import { NativeSessionService,extensionProfile,nativeMessage,desktopRedirect,DESKTOP_PROFILE,NATIVE_REDIRECT } from '../src/native-sessions.js';
import { createDesktopHttp } from '../src/desktop-http.js';
import { createExtensionHttp } from '../src/extension-http.js';
import { createIdentityRuntime } from '../src/identity-runtime.js';
import { base64urlEncode } from '../src/tokens.js';
import { authenticator } from './passkey-fixture.js';
const NOW=1_800_000_000_000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',verifier='e'.repeat(43),state='s'.repeat(43);
const REDIR='http://127.0.0.1:49300/cb/'+'a'.repeat(43),REDIR2='http://127.0.0.1:51234/cb/'+'b'.repeat(43);
const EXTR='https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/',EXTO='chrome-extension://abcdefghijklmnopabcdefghijklmnop';
const enc=u=>base64urlEncode(new Uint8Array(u));
async function newKey(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);return{priv:k.privateKey,pub:enc(await crypto.subtle.exportKey('raw',k.publicKey))};}
async function sign(k,m){return enc(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.priv,nativeMessage(m)));}
async function setup(){
 const db=database();let now=NOW;const clock=()=>now;
 const identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock});
 const {token}=await identity.issueEmailChallenge({purpose:'signup-email',email:'a@example.com'});
 const c=await signup.begin({email:'a@example.com',emailToken:token,binding:'binding'}),a=authenticator();
 const account=await signup.finish({token:c.token,binding:'binding',response:a.registration({expected:c.options.challenge})});
 const proof={...account,verifiedAt:NOW,purpose:'authenticate'},sessions=new DeviceSessionService(db,{clock}),web=await sessions.issue({proof,clientKind:'web'});
 const desktop=new NativeSessionService(db,{clock,profile:DESKTOP_PROFILE}),nat=new NativeSessionService(db,{clock});
 const http=createDesktopHttp({sessions,desktop,db,clock});
 const k=await newKey();
 const q=(sql,...p)=>db.sqlite.prepare(sql).get(...p);
 const call=(path,{method='POST',origin,auth,data,raw,type='application/json'}={})=>http.fetch(new Request(API+path,{method,headers:{...(type?{'content-type':type}:{}),...(origin?{origin}:{}),...(auth?{authorization:'Bearer '+auth}:{})},body:method==='GET'?undefined:raw??JSON.stringify(data??{})}),{clientAddress:'1.2.3.4'});
 return{db,q,sessions,web,desktop,nat,http,call,k,proof,setNow:v=>now=v};
}
const beginBody=async(o={})=>({challenge:await pkceChallenge(verifier),confirm:true,redirect_uri:REDIR,state,...o});
const query=r=>new URL(r).searchParams;

test('desktop loopback redirect pattern: accept matrix',()=>{
 for(const good of ['http://127.0.0.1:1024/cb/'+'a'.repeat(16),'http://127.0.0.1:65535/cb/'+'a'.repeat(64),REDIR,REDIR2,'http://127.0.0.1:8080/cb/'+'A1_-'.repeat(11)])assert.equal(desktopRedirect(good),true,good);
});
test('desktop loopback redirect pattern: reject matrix',()=>{
 const bad=[
  'https://127.0.0.1:49300/cb/'+'a'.repeat(43),           // https never
  'http://localhost:49300/cb/'+'a'.repeat(43),             // no DNS names
  'http://127.1:49300/cb/'+'a'.repeat(43),                 // shorthand loopback
  'http://[::1]:49300/cb/'+'a'.repeat(43),                 // IPv6 loopback
  'http://0x7f.0.0.1:49300/cb/'+'a'.repeat(43),            // hex host
  'http://127.0.0.1:80/cb/'+'a'.repeat(43),                // port too low
  'http://127.0.0.1:1023/cb/'+'a'.repeat(43),
  'http://127.0.0.1:65536/cb/'+'a'.repeat(43),
  'http://127.0.0.1:08080/cb/'+'a'.repeat(43),             // leading zero
  'http://127.0.0.1/cb/'+'a'.repeat(43),                   // no port
  'http://127.0.0.1:49300/',                               // no /cb/ segment
  'http://127.0.0.1:49300/cb/'+'a'.repeat(15),             // segment too short
  'http://127.0.0.1:49300/cb/'+'a'.repeat(65),             // segment too long
  'http://127.0.0.1:49300/cb/'+'a'.repeat(43)+'/extra',    // extra segment
  'http://127.0.0.1:49300/cb/'+'a'.repeat(43)+'/',         // trailing slash
  'http://127.0.0.1:49300/cb/'+'a'.repeat(43)+'?x=1',      // query
  'http://127.0.0.1:49300/cb/'+'a'.repeat(43)+'#f',        // fragment
  'http://u@127.0.0.1:49300/cb/'+'a'.repeat(43),           // userinfo
  'http://127.0.0.1:49300/cb/'+'a'.repeat(42)+'+',         // non-b64url char
  'http://127.0.0.1:49300/CB/'+'a'.repeat(43),             // case-sensitive segment name
  'not a url','',undefined,42,null,
 ];
 for(const b of bad)assert.equal(desktopRedirect(b),false,JSON.stringify(b));
});
test('profile: desktop kind accepted, web still refused, native profile unchanged',()=>{
 const db=database();
 assert.ok(new NativeSessionService(db,{profile:DESKTOP_PROFILE}).kind==='desktop');
 assert.throws(()=>new NativeSessionService(db,{profile:{kind:'web'}}),TypeError);
 assert.equal(Object.isFrozen(DESKTOP_PROFILE),true);
 assert.equal(typeof DESKTOP_PROFILE.redirect,'function');
 db.sqlite.close();
});
test('migration 0071 widens both CHECKs and the rebuild preserves children and trigger',()=>{
 const m=readFileSync(new URL('../migrations/0071_desktop_client_kind.sql',import.meta.url),'utf8');
 assert.match(m,/client_kind IN \('web', 'android', 'extension', 'desktop'\)/);
 assert.match(m,/CHECK\(client_kind IN \('android','extension','desktop'\)\)/);
 assert.match(m,/realtime_device_revoke/);assert.match(m,/realtime_ticket_activity/);
 const db=database();
 const names=db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('access_lineages','assignment_intents','browser_exchanges','device_access_handles','device_refresh_handles','device_session_info','enrolled_approvals','google_enrollment_grants','native_challenges','native_keys','passkey_add_authorizations','realtime_tickets','rule_intents')").all();
 assert.equal(names.length,13);
 assert.equal(db.sqlite.prepare("SELECT count(*) n FROM sqlite_master WHERE type='trigger' AND name IN ('realtime_device_revoke','realtime_ticket_activity')").get().n,2);
 assert.equal(db.sqlite.prepare("SELECT count(*) n FROM sqlite_master WHERE name LIKE '_bak_%'").get().n,0,'no backup tables left behind');
 db.sqlite.close();
});
test('begin: web bearer + APP origin + explicit confirm only; code and state ride the QUERY; full URI pattern-validated',async()=>{
 const f=await setup(),ok=await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:await beginBody()});assert.equal(ok.status,200);
 const j=await ok.json(),u=new URL(j.redirect);
 assert.equal(u.origin,REDIR.split('/cb/')[0]);assert.equal(u.hash,'');
 assert.ok(query(j.redirect).get('code'));assert.equal(query(j.redirect).get('state'),state);
 assert.equal(ok.headers.get('access-control-allow-origin'),APP);
 for(const [name,over] of [['no confirm',{confirm:undefined}],['confirm string',{confirm:'true'}],['confirm false',{confirm:false}],['https uri',{redirect_uri:REDIR.replace('http:','https:')}],['localhost',{redirect_uri:REDIR.replace('127.0.0.1','localhost')}],['low port',{redirect_uri:REDIR.replace('49300','80')}],['query in uri',{redirect_uri:REDIR+'?x=1'}],['bad challenge',{challenge:'x'}],['bad state',{state:'x'}]]){
  const b=await beginBody(over);if(over.confirm===undefined)delete b.confirm;
  assert.equal((await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:b})).status,400,name);}
 assert.equal((await f.call('/auth/desktop/begin',{auth:f.web.access,data:await beginBody()})).status,403,'no origin');
 assert.equal((await f.call('/auth/desktop/begin',{origin:EXTO,auth:f.web.access,data:await beginBody()})).status,403,'extension origin');
 assert.equal((await f.call('/auth/desktop/begin',{origin:APP,data:await beginBody()})).status,401,'no bearer');
 assert.equal((await f.call('/auth/desktop/begin?x=1',{origin:APP,auth:f.web.access,data:await beginBody()})).status,400);
 assert.equal((await f.call('/auth/desktop/begin',{method:'GET',origin:APP,auth:f.web.access})).status,405,'a page load (GET) mints nothing');
 assert.equal(f.q("SELECT count(*) n FROM native_exchanges WHERE client_kind='desktop'").n,1);
 assert.equal(f.q("SELECT source_device_id s FROM native_exchanges WHERE client_kind='desktop'").s,f.web.deviceId,'web source device recorded');
 f.db.sqlite.close();
});
test('full flow: begin -> exchange (query code, exact URI) -> challenge -> signed renew -> bearer logout; token routes never emit CORS headers',async()=>{
 const f=await setup(),j=await (await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:await beginBody()})).json(),code=query(j.redirect).get('code');
 const ex=await f.call('/auth/desktop/exchange',{data:{code,redirect_uri:REDIR,renewal_key:f.k.pub,verifier}});assert.equal(ex.status,200);assert.equal(ex.headers.get('access-control-allow-origin'),null);
 const e=await ex.json(),a=await f.sessions.authenticate(e.access);assert.equal(a.clientKind,'desktop');
 assert.equal(f.q("SELECT count(*) n FROM device_sessions WHERE client_kind='desktop'").n,1);
 assert.equal(f.q('SELECT public_key p FROM native_keys WHERE device_id=?',e.device_id).p,f.k.pub);
 const ch=await (await f.call('/auth/desktop/challenge',{data:{device_id:e.device_id,purpose:'renew'}})).json();
 const sig=await sign(f.k,{purpose:'renew',deviceId:e.device_id,nonce:ch.nonce,expiresAt:ch.expires_at,profile:DESKTOP_PROFILE});
 const rn=await f.call('/auth/desktop/renew',{data:{device_id:e.device_id,nonce:ch.nonce,expires_at:ch.expires_at,signature:sig}});assert.equal(rn.status,200);
 assert.equal((await f.call('/auth/desktop/renew',{data:{device_id:e.device_id,nonce:ch.nonce,expires_at:ch.expires_at,signature:sig}})).status,401,'replayed nonce never renews');
 assert.equal((await f.call('/auth/desktop/logout',{auth:(await rn.json()).access,raw:''})).status,204);
 assert.equal(await f.sessions.authenticate(e.access),undefined);
 f.db.sqlite.close();
});
test('token routes require Origin ABSENT: web, extension, null and foreign origins are refused before any work',async()=>{
 const f=await setup(),code=query((await (await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:await beginBody()})).json()).redirect).get('code');
 const d={code,redirect_uri:REDIR,renewal_key:f.k.pub,verifier};
 for(const o of [APP,'null','https://evil.example',EXTO])assert.equal((await f.call('/auth/desktop/exchange',{origin:o,data:d})).status,403,o);
 assert.equal((await f.call('/auth/desktop/exchange',{data:{...d,redirect_uri:REDIR2}})).status,401,'minted for one listener, presented for another');
 assert.equal((await f.call('/auth/desktop/exchange',{data:{...d,extra:1}})).status,400);
 assert.equal((await f.call('/auth/desktop/exchange',{data:d})).status,200);
 const drp=await f.call('/auth/desktop/exchange',{data:d});assert.equal(drp.status,200,'v3: identical replay settles positive');assert.deepEqual(await drp.json(),{device_id:(await f.db.sqlite.prepare("SELECT device_id d FROM native_exchange_outcomes").get()).d,outcome:'existing',grant_state:'none'});
 assert.equal((await f.call('/auth/desktop/exchange',{method:'GET'})).status,405);
 assert.equal((await f.call('/auth/desktop/exchange?code=1',{data:d})).status,400);
 f.db.sqlite.close();
});
test('source web device revoked after mint spends the code and creates nothing; generation bump blocks too',async()=>{
 for(const mode of ['revoke','generation']){
  const f=await setup(),code=query((await (await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:await beginBody()})).json()).redirect).get('code');
  if(mode==='revoke')await f.sessions.revoke({ownerId:f.proof.ownerId,deviceId:f.web.deviceId});
  else f.db.sqlite.prepare('UPDATE account_security SET generation=generation+1 WHERE owner_id=?').run(f.proof.ownerId);
  assert.equal((await f.call('/auth/desktop/exchange',{data:{code,redirect_uri:REDIR,renewal_key:f.k.pub,verifier}})).status,401,mode);
  assert.equal(f.q("SELECT count(*) n FROM device_sessions WHERE client_kind='desktop'").n,0,mode);
  f.db.sqlite.close();
 }
});
test('desktop logout receipt replay: identical signed request settles true, conflicting request 401s',async()=>{
 const f=await setup(),j=await (await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:await beginBody()})).json();
 const e=await (await f.call('/auth/desktop/exchange',{data:{code:query(j.redirect).get('code'),redirect_uri:REDIR,renewal_key:f.k.pub,verifier}})).json();
 const lo=await (await f.call('/auth/desktop/challenge',{data:{device_id:e.device_id,purpose:'logout'}})).json();
 const body={device_id:e.device_id,nonce:lo.nonce,expires_at:lo.expires_at,signature:await sign(f.k,{purpose:'logout',deviceId:e.device_id,nonce:lo.nonce,expiresAt:lo.expires_at,profile:DESKTOP_PROFILE})};
 assert.equal((await f.call('/auth/desktop/logout',{data:body})).status,204);
 assert.equal((await f.call('/auth/desktop/logout',{data:body})).status,204,'exact replay settles 204');
 const wrong={...body,signature:await sign(await newKey(),{purpose:'logout',deviceId:e.device_id,nonce:lo.nonce,expiresAt:lo.expires_at,profile:DESKTOP_PROFILE})};
 assert.equal((await f.call('/auth/desktop/logout',{data:wrong})).status,401,'conflicting request never replays');
 f.db.sqlite.close();
});
test('kinds never cross: desktop material cannot act as android/extension/web and vice versa',async()=>{
 const f=await setup(),j=await (await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:await beginBody()})).json();
 const e=await (await f.call('/auth/desktop/exchange',{data:{code:query(j.redirect).get('code'),redirect_uri:REDIR,renewal_key:f.k.pub,verifier}})).json();
 // the native service answers indistinguishably but stores NO challenge row for a desktop device
 const ch=await f.nat.challenge({deviceId:e.device_id,purpose:'renew'});
 assert.equal(f.q('SELECT count(*) n FROM native_challenges WHERE device_id=?',e.device_id).n,0,'native service never stores challenges for a desktop device');
 const natSig=await sign(f.k,{purpose:'renew',deviceId:e.device_id,nonce:ch.nonce,expiresAt:ch.expiresAt});
 assert.equal((await f.nat.renew({deviceId:e.device_id,nonce:ch.nonce,expiresAt:ch.expiresAt,signature:natSig})).status,'denied','and the unsigned row can never renew');
 const dch=await f.desktop.challenge({deviceId:e.device_id,purpose:'renew'});
 assert.equal(f.q('SELECT count(*) n FROM native_challenges WHERE device_id=?',e.device_id).n,1,'desktop challenge stored');
 const androidSig=await sign(f.k,{purpose:'renew',deviceId:e.device_id,nonce:dch.nonce,expiresAt:dch.expiresAt}); // default NATIVE profile domain
 assert.equal((await f.desktop.renew({deviceId:e.device_id,nonce:dch.nonce,expiresAt:dch.expiresAt,signature:androidSig})).status,'denied','android-domain signature refused');
 // web bearer never logs out a desktop device; desktop bearer never logs out an extension
 assert.equal((await f.call('/auth/desktop/logout',{auth:f.web.access,raw:''})).status,401,'web bearer');
 const extSvc=new NativeSessionService(f.db,{clock:()=>NOW,profile:extensionProfile([EXTR])});
 const extHttp=createExtensionHttp({sessions:f.sessions,extension:extSvc,db:f.db,redirects:{chrome:EXTR},extensionOrigins:[EXTO],clock:()=>NOW});
 const xr=await extHttp.fetch(new Request(API+'/auth/extension/logout',{method:'POST',headers:{authorization:'Bearer '+e.access}}),{clientAddress:'1.2.3.4'});
 assert.equal(xr.status,401,'desktop bearer refused at the extension boundary');
 assert.equal((await f.desktop.exchange({code:'x.y',verifier,redirectUri:NATIVE_REDIRECT,renewalKey:f.k.pub})),undefined,'android redirect never valid for desktop');
 f.db.sqlite.close();
});
test('mounted in the identity runtime unconditionally (no readiness switch), token routes keep their own Origin rules',async()=>{
 const db=database(),key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 try{
  const app=createIdentityRuntime({db,keys:new Map([['test',key]]),activeKeyId:'test',trustedRequestKey:()=> '192.0.2.1',clock:()=>NOW});
  for(const p of ['/auth/desktop/begin','/auth/desktop/exchange','/auth/desktop/challenge','/auth/desktop/renew','/auth/desktop/logout']){
   const r=await app.fetch(new Request(API+p,{method:'POST',headers:{'content-type':'application/json'},body:'{}'}));
   assert.notEqual(r.status,404,'always routed '+p);assert.ok([400,401,403].includes(r.status),p+' '+r.status);
  }
  const r=await app.fetch(new Request(API+'/auth/desktop/begin',{method:'POST',headers:{origin:APP,'content-type':'application/json'},body:'{}'}));
  assert.equal(r.status,401,'begin routed, needs the web bearer');
  await app.cleanup();
 }finally{db.sqlite.close();}
});
test('desktop exchange stores the platform report; a malformed one is refused before the code is spent',async()=>{
 const f=await setup(),j=await (await f.call('/auth/desktop/begin',{origin:APP,auth:f.web.access,data:await beginBody()})).json(),code=query(j.redirect).get('code');
 const platform={browser:null,os:'linux',name:'Workstation'};
 const bad=await f.call('/auth/desktop/exchange',{data:{code,redirect_uri:REDIR,renewal_key:f.k.pub,verifier,platform:{browser:'chrome',os:'linux',name:null}}});assert.equal(bad.status,400,'browser on a native report');
 assert.equal(f.q('SELECT claimed_at FROM native_exchanges').claimed_at,null,'refused before the code is spent');
 const ex=await f.call('/auth/desktop/exchange',{data:{code,redirect_uri:REDIR,renewal_key:f.k.pub,verifier,platform}});assert.equal(ex.status,200);
 const info=f.q('SELECT browser,os,name FROM device_session_info');assert.equal(info.browser,null);assert.equal(info.os,'linux');assert.equal(info.name,'Workstation');f.db.sqlite.close();
});
