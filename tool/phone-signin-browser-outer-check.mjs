/* global OTPandaPhoneRequester, OTPandaSession */
import {createAuthOnlyWorker} from '../src/auth-only-worker.js';
// Opt-in joined qualification: requires the app checkout and an installed Chromium/Playwright.
// Run with the two explicit environment paths above. Not part of the standalone API suite.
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
import {authenticator} from '../test/passkey-fixture.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',CALLBACK='https://otpanda.github.io/app/';
async function d1(){
 const proxy=await getPlatformProxy({configPath:new URL('../test/wrangler-test.json',import.meta.url).pathname,persist:{path:'/tmp/d1proxy/.state-'+process.pid+'-'+Date.now()}});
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

test('actual Chromium durable requester through outer Worker and real localD1',async()=>{
 const client=process.env.OTPANDA_CLIENT_SOURCE,playwright=process.env.OTPANDA_PLAYWRIGHT_MODULE;
 assert.ok(client&&playwright,'Set OTPANDA_CLIENT_SOURCE to the app checkout and OTPANDA_PLAYWRIGHT_MODULE to the installed Playwright module for this opt-in joined qualification');
 const {chromium}=await import(playwright);
 const {proxy,db}=await d1();const browser=await chromium.launch({headless:true});
 try{
  const {web,pass}=await ownerWeb(db);const http=createAuthOnlyWorker(),yes={limit:async()=>({success:true})};
  const exported=await crypto.subtle.exportKey('raw',await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']));
  const env={DEPLOYMENT_STAGE:'auth-only',DB:db,ACTIVE_KEY_ID:'v1',ENCRYPTION_KEYRING:JSON.stringify([{id:'v1',key:Buffer.from(exported).toString('base64url')}]),IDENTITY_ADDRESS_LIMIT:yes,IDENTITY_AUTH_GLOBAL_LIMIT:yes,IDENTITY_READ_GLOBAL_LIMIT:yes};
  const forward=async r=>{Object.defineProperty(r,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});return http.fetch(r,env);};
  const call=(path,body,headers={})=>forward(post(path,body,{'CF-Connecting-IP':'192.0.2.22',...headers}));
  const bearer={authorization:'Bearer '+web.access};
  const ctx=await browser.newContext();
  await ctx.route(APP+'/app/**',r=>r.fulfill({contentType:'text/html',body:'<!doctype html><title>Isolated local phone qualification</title>'}));
  await ctx.route(API+'/**',async route=>{
   const r=route.request();const res=await forward(new Request(r.url(),{method:r.method(),headers:{...r.headers(),'CF-Connecting-IP':'192.0.2.23'},...(r.postData()?{body:r.postData()}:{} )}));
   await route.fulfill({status:res.status,headers:Object.fromEntries(res.headers),body:Buffer.from(await res.arrayBuffer())});
  });
  const src=readFileSync(client+'/tool/phone-signin-requester.js','utf8');
  let page=await ctx.newPage();await page.goto(APP+'/app/');await page.addScriptTag({content:src});
  const b=await page.evaluate(()=>OTPandaPhoneRequester.create().start());const qr=JSON.parse(b.qr);
  assert.equal((await call('/auth/phone-signin/scan',{request_id:b.requestId,rendezvous:qr[3]},bearer)).status,200);
  await page.close();page=await ctx.newPage();await page.goto(APP+'/app/');await page.addScriptTag({content:src});
  b.number=(await page.evaluate(()=>OTPandaPhoneRequester.create().answer())).number;
  assert.equal((await page.evaluate(()=>OTPandaPhoneRequester.create().resume())).number,b.number);
  const hints=await(await call('/auth/phone-signin/pending',{},bearer)).json();assert.ok(hints.requests.some(r=>r.requestId===b.requestId));
  const ch=await(await call('/auth/phone-signin/challenge',{request_id:b.requestId},bearer)).json();
  assert.equal((await call('/auth/phone-signin/decide',{request_id:b.requestId,number:b.number,proof:{kind:'passkey',token:ch.token,response:pass.assertion({expected:ch.options.challenge})},deny:false},bearer)).status,200);
  assert.equal((await page.evaluate(()=>OTPandaPhoneRequester.create().resume())).status,'approved');
  const grant=await page.evaluate(()=>OTPandaPhoneRequester.create().claim());
  await page.reload();await page.addScriptTag({content:src});
  assert.deepEqual(await page.evaluate(()=>OTPandaPhoneRequester.create().claim()),grant,'retry after full reload settles same exact grant');
  // Actual production bootstrap consumer adopts the requester claim itself.
  await page.addScriptTag({content:readFileSync(client+'/tool/session-bootstrap.js','utf8')});
  await page.evaluate(async()=>{await OTPandaSession.ready;await OTPandaSession.phoneClaim();});
  assert.equal(await page.evaluate(()=>OTPandaSession.status()),'restored');
  const managed=await page.evaluate(()=>OTPandaSession.read('/v1/manage/session'));
  assert.equal(managed.status,200,managed.body);assert.ok(JSON.parse(managed.body).ownerId,managed.body);
  assert.equal(await page.evaluate(()=>OTPandaPhoneRequester.create().resume()),null);

 }finally{await browser.close();await proxy.dispose();}
});
