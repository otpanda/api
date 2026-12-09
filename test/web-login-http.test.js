import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {AccountIdentityService} from '../src/account-identity.js';
import {PasskeySignupService} from '../src/passkey-signup.js';
import {PasskeyService} from '../src/passkey-service.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {BrowserExchangeService,pkceChallenge} from '../src/browser-exchanges.js';
import {createWebLoginHttp} from '../src/web-login-http.js';
import {WebLoginHandoffService} from '../src/web-login-handoff.js';
import {authenticator} from './passkey-fixture.js';
const NOW=1_800_000_000_000,REDIRECT='https://otpanda.github.io/app/',VERIFIER='a'.repeat(43);
async function setup(){
 const db=database();let now=NOW;const clock=()=>now,identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock}),a=authenticator();
 const email='a@example.com',{token}=await identity.issueEmailChallenge({purpose:'signup-email',email});
 const c=await signup.begin({email,emailToken:token,binding:'signup'}),account=await signup.finish({token:c.token,binding:'signup',response:a.registration({expected:c.options.challenge})});
 const passkeys=new PasskeyService(db,{clock}),sessions=new DeviceSessionService(db,{clock}),exchanges=new BrowserExchangeService(db,{clock,redirectUri:REDIRECT}),login=new WebLoginHandoffService(db,{passkeys,sessions,exchanges,clock});
 const context={binding:'x'.repeat(43),state:'s'.repeat(43),challenge:await pkceChallenge(VERIFIER),redirectUri:REDIRECT};
 let counter=0;function assertion(c){const response=a.assertion({expected:c.options.challenge,counter:++counter});response.response.userHandle=Buffer.from(account.ownerId).toString('base64url');return response;}
 return {http:createWebLoginHttp({db,login,clock}),db,login,sessions,exchanges,passkeys,context,assertion,account,setNow:v=>now=v};
}
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
const metadata={clientAddress:'test-client'};
async function start(x){const q=new URLSearchParams({challenge:x.context.challenge,state:x.context.state,redirect_uri:REDIRECT});const r=await x.http.fetch(new Request(API+'/auth/login/start?'+q),metadata);assert.equal(r.status,303);const cookie=r.headers.get('set-cookie').split(';')[0],q2=new URLSearchParams(new URL(r.headers.get('location')).hash.slice(1)),c=JSON.parse(Buffer.from(q2.get('login'),'base64url'));return {cookie,c};}
async function handoff(x){const s=await start(x),r=await x.http.fetch(new Request(API+'/auth/login/verify',{method:'POST',headers:{Origin:APP,'Content-Type':'application/json'},body:JSON.stringify({token:s.c.token,response:x.assertion(s.c)})}),metadata);assert.equal(r.status,200);assert.equal(r.headers.get('Access-Control-Allow-Origin'),APP);return {...s,...await r.json()};}
async function completion(x,h,{origin=API,binding=h.cookie,csrfMismatch=false}={}){const r=await x.http.fetch(new Request(API+'/auth/login/complete'),metadata);assert.equal(r.status,200);const text=await r.text(),csrf=r.headers.get('set-cookie').split(';')[0],value=csrf.slice(csrf.indexOf('=')+1);assert.ok(text.indexOf('history.replaceState')<text.indexOf('new URLSearchParams'));return x.http.fetch(new Request(API+'/auth/login/complete',{method:'POST',headers:{Origin:origin,'Content-Type':'application/x-www-form-urlencoded',Cookie:binding+'; '+csrf},body:new URLSearchParams({csrf:csrfMismatch?'wrong':value,handoff:h.handoff})}),metadata);}
test('HTTP start/assertion/completion return refresh only as HttpOnly host cookie and fixed PKCE callback',async()=>{const x=await setup(),h=await handoff(x);assert.equal(h.refresh,undefined);const r=await completion(x,h);assert.equal(r.status,303);const target=new URL(r.headers.get('location'));assert.equal(target.origin+target.pathname,REDIRECT);assert.equal(target.search,'');assert.ok(!r.headers.get('location').includes('refresh'));const q=new URLSearchParams(target.hash.slice(1)),a=await x.exchanges.exchange({code:q.get('code'),verifier:VERIFIER,redirectUri:REDIRECT});assert.ok(await x.sessions.authenticate(a.access));const cookies=r.headers.getSetCookie();assert.ok(cookies.some(c=>c.startsWith('__Host-otpanda_device=')&&c.includes('HttpOnly')&&c.includes('Secure')&&c.includes('SameSite=Lax')&&!c.includes('Domain=')));assert.equal(await r.text(),'');assert.equal((await completion(x,h)).status,401);x.db.sqlite.close();});
test('cross-browser cookie swap, cross-site POST and CSRF mismatch deny without consuming valid completion',async()=>{const x=await setup(),h=await handoff(x);assert.equal((await completion(x,h,{binding:'__Host-otpanda_login='+'d'.repeat(61)})).status,401);assert.equal((await completion(x,h,{origin:APP})).status,403);assert.equal((await completion(x,h,{csrfMismatch:true})).status,403);assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM device_sessions').get().n,0);assert.equal((await completion(x,h)).status,303);x.db.sqlite.close();});
test('exact origins, query keys, methods, CORS and body limits fail closed',async()=>{const x=await setup();for(const url of ['https://evil.example/auth/login/start',API+'/auth/login/start?redirect_uri=https://evil.example',API+'/auth/login/complete?handoff=bad'])assert.ok((await x.http.fetch(new Request(url),metadata)).status>=400);for(const origin of ['https://evil.example',API,'null'])assert.equal((await x.http.fetch(new Request(API+'/auth/login/verify',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:'{}'}),metadata)).status,403);const preflight=extra=>new Request(API+'/auth/login/verify',{method:'OPTIONS',headers:{Origin:APP,'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':extra}});assert.equal((await x.http.fetch(preflight('content-type'),metadata)).status,204);assert.equal((await x.http.fetch(preflight('authorization'),metadata)).status,403);assert.equal((await x.http.fetch(new Request(API+'/auth/login/verify',{method:'POST',headers:{Origin:APP,'Content-Type':'application/json'},body:'x'.repeat(16385)}),metadata)).status,400);x.db.sqlite.close();});
test('trusted client address drives rate limit, not forwarding headers',async()=>{const x=await setup();assert.equal((await x.http.fetch(new Request(API+'/auth/login/complete'))).status,503);for(let n=0;n<15;n++)assert.equal((await x.http.fetch(new Request(API+'/auth/login/complete',{headers:{'X-Forwarded-For':String(n)}}),metadata)).status,200);assert.equal((await x.http.fetch(new Request(API+'/auth/login/complete'),metadata)).status,429);x.db.sqlite.close();});

test('same-origin completion alone uses prior HttpOnly refresh; failure leaves it untouched',async()=>{
 const x=await setup(),old=await x.sessions.issue({proof:{...x.account,verifiedAt:NOW,purpose:'authenticate'},clientKind:'web'}),h=await handoff(x);
 const cookie=h.cookie+'; __Host-otpanda_device='+old.refresh;
 const denied=await completion(x,h,{binding:cookie,csrfMismatch:true});assert.equal(denied.status,403);assert.equal(denied.headers.get('set-cookie'),null);assert.ok(await x.sessions.authenticate(old.access));
 const result=await completion(x,h,{binding:cookie});assert.equal(result.status,303);assert.equal(await x.sessions.authenticate(old.access),undefined);
 assert.ok(result.headers.getSetCookie().some(c=>c.startsWith('__Host-otpanda_device=')&&!c.includes(old.refresh)));
 assert.equal(result.headers.get('location').includes(old.refresh),false);x.db.sqlite.close();
});
test('start accepts the optional platform report and completion records it',async()=>{
 const x=await setup(),platform=JSON.stringify({browser:'chrome',os:'mac',name:null});
 const q=new URLSearchParams({challenge:x.context.challenge,state:x.context.state,redirect_uri:REDIRECT,platform});
 const r=await x.http.fetch(new Request(API+'/auth/login/start?'+q),metadata);assert.equal(r.status,303);
 assert.equal(JSON.parse(x.db.sqlite.prepare('SELECT platform FROM web_login_starts').get().platform).browser,'chrome');
 const cookie=r.headers.get('set-cookie').split(';')[0],q2=new URLSearchParams(new URL(r.headers.get('location')).hash.slice(1)),c=JSON.parse(Buffer.from(q2.get('login'),'base64url'));
 const v=await x.http.fetch(new Request(API+'/auth/login/verify',{method:'POST',headers:{Origin:APP,'Content-Type':'application/json'},body:JSON.stringify({token:c.token,response:x.assertion(c)})}),metadata);assert.equal(v.status,200);
 const h={...await v.json(),cookie},done=await completion(x,h);assert.equal(done.status,303);
 const info=x.db.sqlite.prepare('SELECT browser,os,name FROM device_session_info').get();assert.equal(info.browser,'chrome');assert.equal(info.os,'mac');assert.equal(info.name,null);x.db.sqlite.close();
});
test('a malformed platform report is refused before the ceremony begins',async()=>{
 const x=await setup(),base='challenge='+x.context.challenge+'&state='+x.context.state+'&redirect_uri='+encodeURIComponent(REDIRECT);
 for(const p of ['{bad','{"browser":"netscape","os":"mac","name":null}','{"browser":"chrome","os":"mac","name":"work"}','{"browser":"chrome","os":"mac"}','{"browser":"chrome","os":"mac","name":null,"x":1}','x'.repeat(300)])assert.equal((await x.http.fetch(new Request(API+'/auth/login/start?'+base+'&platform='+encodeURIComponent(p)),metadata)).status,400,p.slice(0,30));
 assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM web_login_starts').get().n,0);x.db.sqlite.close();
});
