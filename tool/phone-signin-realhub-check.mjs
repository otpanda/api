/* global OTPandaPhoneRequester, OTPandaSession, phoneChanges, stopPhoneWatch, document */
import {PhoneSigninService} from '../src/phone-signin.js';
import {cleanupIdentity} from '../src/identity-cleanup.js';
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
import {readFileSync,readdirSync,existsSync} from 'node:fs';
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
 assert.ok(client&&playwright,'Set OTPANDA_CLIENT_SOURCE and OTPANDA_PLAYWRIGHT_MODULE for this opt-in joined qualification');
 const {chromium}=await import(playwright);
 const {Miniflare,convertV4MiniflareOptions}=await import('miniflare');
 const hubRuntime=new Miniflare(convertV4MiniflareOptions({name:'phonehub',modules:true,script:readFileSync(new URL('../src/realtime-hub.js',import.meta.url),'utf8').replaceAll('export const ','const ').replaceAll('export function ','function ')+'\nexport default {fetch(){return new Response(null,{status:404})}};',compatibilityDate:'2024-09-25',durableObjects:{REALTIME_HUB:'RealtimeHub'}}));
 const actualHub=await hubRuntime.getDurableObjectNamespace('REALTIME_HUB');
 const {proxy,db}=await d1();const browser=await chromium.launch({headless:true});
 try{
  let queryCount=0;const perRoute={};
  const statement=st=>new Proxy(st,{get(target,k){if(k==='bind')return(...a)=>statement(target.bind(...a));if(['first','all','run','raw'].includes(k))return(...a)=>{queryCount++;return target[k](...a)};const v=target[k];return typeof v==='function'?v.bind(target):v;}});
  const measured={prepare:sql=>statement(db.prepare(sql)),batch:ss=>{queryCount+=ss.length;return db.batch(ss)},exec:sql=>{queryCount++;return db.exec(sql)}};
  const {web,pass}=await ownerWeb(db);let virtualNow=0,loseExchange=true,loseRenew=false,renewResults=[],exchangeResults=[];const http=createAuthOnlyWorker({clock:()=>Date.now()+virtualNow}),yes={limit:async()=>({success:true})};
  const exported=await crypto.subtle.exportKey('raw',await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']));
  const env={DEPLOYMENT_STAGE:'auth-only',DB:measured,ACTIVE_KEY_ID:'v1',ENCRYPTION_KEYRING:JSON.stringify([{id:'v1',key:Buffer.from(exported).toString('base64url')}]),IDENTITY_ADDRESS_LIMIT:yes,IDENTITY_AUTH_GLOBAL_LIMIT:yes,IDENTITY_READ_GLOBAL_LIMIT:yes,REALTIME_HUB:{idFromName:n=>actualHub.idFromName(n),get:id=>({fetch:async(...args)=>{try{const r=await actualHub.get(id).fetch(...args);console.log('HUB',args[0]?.url??args[0],r.status);return r;}catch(e){console.log('HUBERROR',e);throw e;}}})},REALTIME_ADDRESS_LIMIT:yes,REALTIME_GLOBAL_LIMIT:yes,REALTIME_TICKET_LIMIT:yes};
  const forward=async r=>{Object.defineProperty(r,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});const before=queryCount;const result=await http.fetch(r,env);const path=new URL(r.url).pathname;const used=queryCount-before;perRoute[path]=Math.max(perRoute[path]??0,used);assert.ok(used<=50,path+' exceeds 50 local statement calls: '+used);return result;};
  const call=(path,body,headers={})=>forward(post(path,body,{'CF-Connecting-IP':'192.0.2.22',...headers}));
  const bearer={authorization:'Bearer '+web.access};
  const ctx=await browser.newContext();
  const compiled=process.env.PHONE_COMPILED_ROOT==='1';
  await ctx.route(APP+'/app/**',r=>{if(!compiled)return r.fulfill({contentType:'text/html',body:'<!doctype html><title>Isolated local phone qualification</title>'});const path=new URL(r.request().url()).pathname.slice('/app/'.length)||'index.html';if(path.includes('..'))throw Error('invalid path');const file=client+'/build/web/'+path;if(!existsSync(file))return r.fulfill({status:404,body:''});const ext=path.split('.').pop(),mime={html:'text/html',js:'text/javascript',json:'application/json',wasm:'application/wasm',png:'image/png',ttf:'font/ttf',otf:'font/otf'}[ext]??'application/octet-stream';return r.fulfill({contentType:mime,body:readFileSync(file)});});
  await ctx.route(API+'/**',async route=>{
   const r=route.request();const res=await forward(new Request(r.url(),{method:r.method(),headers:{...r.headers(),'CF-Connecting-IP':'192.0.2.23'},...(r.postData()?{body:r.postData()}:{} )}));
   const bytes=Buffer.from(await res.arrayBuffer());
   if(new URL(r.url()).pathname==='/auth/exchange'&&res.status===200){exchangeResults.push(JSON.parse(bytes));if(loseExchange){loseExchange=false;return route.abort('failed');}}
   if(new URL(r.url()).pathname==='/auth/renew'&&res.status===200){renewResults.push(JSON.parse(bytes));if(loseRenew){loseRenew=false;return route.abort('failed');}}
   await route.fulfill({status:res.status,headers:Object.fromEntries(res.headers),body:bytes});
  });
  await ctx.routeWebSocket('wss://otpanda-api.abrahammurciano.workers.dev/auth/phone-signin/wait',async route=>{
    // Browser route adapter to the actual runtime socket, no message fixtures.
    const protocols=await page.evaluate(()=>globalThis.phoneOfferedProtocols);
    const upgraded=await forward(new Request(API+'/auth/phone-signin/wait',{headers:{'CF-Connecting-IP':'192.0.2.26',upgrade:'websocket','Sec-WebSocket-Protocol':protocols.join(', '),Origin:APP}}));
    assert.equal(upgraded.status,101);const socket=upgraded.webSocket;socket.accept();
    socket.addEventListener('message',e=>route.send(e.data));route.onClose(()=>{try{socket.close(1000,'done');}catch{}});
  });
  await ctx.addInitScript(()=>{const RealWebSocket=WebSocket;globalThis.WebSocket=class extends RealWebSocket{constructor(url,protocols){if(String(url).includes('/auth/phone-signin/wait'))globalThis.phoneOfferedProtocols=protocols;super(url,protocols);}};});
  const src=readFileSync(client+'/tool/phone-signin-requester.js','utf8');
  let page=await ctx.newPage();page.on('console',m=>console.log('PAGE',m.text()));page.on('pageerror',e=>console.log('PAGEERROR',e.message));await page.goto(APP+'/app/');await page.addScriptTag({content:src});
  const enable=async()=>{await page.waitForFunction(()=>document.querySelector('flt-semantics-placeholder'));await page.evaluate(()=>document.querySelector('flt-semantics-placeholder')?.click());};
  if(compiled){await enable();await page.getByRole('button',{name:'Sign in with your phone'}).click();await page.waitForFunction(async()=>!!await OTPandaPhoneRequester.create().resume());}
  const b=await page.evaluate(()=>OTPandaPhoneRequester.create().start());const qr=JSON.parse(b.qr);
  const requestSign=async purpose=>page.evaluate(async({purpose,id})=>{const r=indexedDB.open('otpanda-phone-requester-v1');const d=await new Promise(ok=>r.onsuccess=()=>ok(r.result));const q=d.transaction('pending').objectStore('pending').get('active');const p=await new Promise(ok=>q.onsuccess=()=>ok(q.result));const at=Date.now(),sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},p.key,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,id,at])));return {request_id:id,at,signature:btoa(String.fromCharCode(...new Uint8Array(sig))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')};},{purpose,id:b.requestId});
  const ticket=await(await call('/auth/phone-signin/wait-ticket',await requestSign('ticket'))).json();assert.ok(ticket.ticket,JSON.stringify(ticket));
  const connect=()=>forward(new Request(API+'/auth/phone-signin/wait',{headers:{'CF-Connecting-IP':'192.0.2.25',upgrade:'websocket','Sec-WebSocket-Protocol':'otpanda.v1, '+ticket.ticket,Origin:APP}}));
  const upgraded=await connect();assert.equal(upgraded.status,101);assert.equal(upgraded.headers.get('sec-websocket-protocol'),'otpanda.v1');
  const ws=upgraded.webSocket;assert.ok(ws);ws.accept();
  const next=()=>new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('no realDO changed hint')),5000);ws.addEventListener('message',e=>{clearTimeout(timer);resolve(e.data);},{once:true});});
  assert.equal((await connect()).status,401,'one-use ticket replay refuses');
  await page.evaluate(()=>{const RealWebSocket=WebSocket;globalThis.WebSocket=class extends RealWebSocket{constructor(url,protocols){globalThis.phoneOfferedProtocols=protocols;super(url,protocols);}};globalThis.phoneChanges=[];globalThis.stopPhoneWatch=OTPandaPhoneRequester.create().watch(v=>phoneChanges.push(v));});
  await page.waitForFunction(()=>phoneChanges.some(v=>v.status==='pending'));
  const attached=next();
  assert.equal((await call('/auth/phone-signin/scan',{request_id:b.requestId,rendezvous:qr[3]},bearer)).status,200);
  assert.equal(await attached,'{"v":1,"t":"changed"}');
  await page.waitForFunction(()=>phoneChanges.some(v=>/^\d{6}$/.test(v.number)));
  await page.evaluate(()=>stopPhoneWatch());
  await page.close();page=await ctx.newPage();await page.goto(APP+'/app/');await page.addScriptTag({content:src});
  if(compiled){await enable();await page.getByRole('button',{name:'Sign in with your phone'}).click();}
  b.number=(await page.evaluate(()=>OTPandaPhoneRequester.create().answer())).number;
  assert.equal((await page.evaluate(()=>OTPandaPhoneRequester.create().resume())).number,b.number);
  const hints=await(await call('/auth/phone-signin/pending',{},bearer)).json();assert.ok(hints.requests.some(r=>r.requestId===b.requestId));
  const restoredChoices=await(await call('/auth/phone-signin/presentation',{request_id:b.requestId},bearer)).json();assert.equal(restoredChoices.choices.length,3);assert.equal(new Set(restoredChoices.choices).size,3);assert.ok(restoredChoices.choices.includes(b.number));assert.deepEqual(Object.keys(restoredChoices).sort(),['choices','expiresAt']);
  assert.deepEqual((await(await call('/auth/phone-signin/presentation',{request_id:b.requestId},bearer)).json()).choices,restoredChoices.choices,'stable decoys prevent intersection leak');
  assert.equal((await call('/auth/phone-signin/presentation',{request_id:b.requestId})).status,401);
  if(compiled)virtualNow+=61000;
  const decisionHint=next();
  const ch=await(await call('/auth/phone-signin/challenge',{request_id:b.requestId},bearer)).json();
  assert.equal((await call('/auth/phone-signin/decide',{request_id:b.requestId,number:b.number,proof:{kind:'passkey',token:ch.token,response:pass.assertion({expected:ch.options.challenge})},deny:false},bearer)).status,200);
  assert.equal(await decisionHint,'{"v":1,"t":"changed"}');
  ws.close();
  if(compiled){
    await page.getByText('Try again',{exact:true}).waitFor({timeout:15000});
    assert.equal(exchangeResults.length,1);
    await page.reload();await enable();await page.getByRole('button',{name:'Sign in with your phone'}).click();
    await page.waitForFunction(()=>OTPandaSession.status()==='restored');
    assert.equal(exchangeResults.length,2);assert.deepEqual(exchangeResults[0],exchangeResults[1]);
    assert.equal(await page.evaluate(()=>OTPandaPhoneRequester.create().resume()),null);
  }else{
  assert.equal((await page.evaluate(()=>OTPandaPhoneRequester.create().resume())).status,'approved');
  const grant=await page.evaluate(()=>OTPandaPhoneRequester.create().claim());
  await page.reload();await page.addScriptTag({content:src});
  assert.deepEqual(await page.evaluate(()=>OTPandaPhoneRequester.create().claim()),grant,'retry after full reload settles same exact grant');
  virtualNow+=61000; // suspended > the old 60s exchange window, within original approval deadline
  // Actual production bootstrap consumer adopts the requester claim itself.
  await page.addScriptTag({content:readFileSync(client+'/tool/session-bootstrap.js','utf8')});
  await page.evaluate(async()=>{await OTPandaSession.ready;await OTPandaSession.phoneClaim().then(()=>{throw Error('lost reply must fail locally');},()=>{});});
  assert.equal(exchangeResults.length,1);assert.equal(await page.evaluate(()=>OTPandaSession.status()),'idle');
  await page.reload();await page.addScriptTag({content:src});
  await page.addScriptTag({content:readFileSync(client+'/tool/session-bootstrap.js','utf8')});
  await page.evaluate(async()=>{await OTPandaSession.ready;await OTPandaSession.phoneClaim();});
  assert.equal(exchangeResults.length,2);assert.deepEqual(exchangeResults[0],exchangeResults[1],'lost committed reply reload returns exact same access and renewal chain');
  const counts=await db.prepare('SELECT (SELECT count(*) FROM phone_exchange_outcomes) AS outcomes,(SELECT count(*) FROM phone_signin_delegations WHERE exchange_redeemed_at IS NOT NULL) AS redeemed').first();assert.equal(counts.outcomes,1);assert.equal(counts.redeemed,1);
  assert.equal(await page.evaluate(()=>OTPandaSession.status()),'restored');
  const managed=await page.evaluate(()=>OTPandaSession.read('/v1/manage/session'));
  assert.equal(managed.status,200,managed.body);assert.ok(JSON.parse(managed.body).ownerId,managed.body);
  assert.equal(await page.evaluate(()=>OTPandaPhoneRequester.create().resume()),null);
  }
  // Completed-session reload uses the same durable nonextractable key and lineage.
  if(!compiled){
    console.log('PROFILE_BEFORE_RELOAD',await page.evaluate(()=>OTPandaPhoneRequester.create().withSession(async c=>{const p=await c.read();return p?{...p,key:{type:p.key.type,extractable:p.key.extractable}}:null})));
    const old=await page.evaluate(()=>OTPandaSession.access());
    await page.reload();await page.addScriptTag({content:src});await page.addScriptTag({content:readFileSync(client+'/tool/session-bootstrap.js','utf8')});await page.evaluate(()=>OTPandaSession.ready);
    assert.equal(await page.evaluate(()=>OTPandaSession.status()),'restored');assert.notEqual(await page.evaluate(()=>OTPandaSession.access()),old);
    assert.equal((await page.evaluate(()=>OTPandaSession.read('/v1/manage/session'))).status,200);
    const second=await ctx.newPage();await second.goto(APP+'/app/');await second.addScriptTag({content:src});await second.addScriptTag({content:readFileSync(client+'/tool/session-bootstrap.js','utf8')});await second.evaluate(()=>OTPandaSession.ready);
    assert.equal(await second.evaluate(()=>OTPandaSession.status()),'restored');assert.equal((await second.evaluate(()=>OTPandaSession.read('/v1/manage/session'))).status,200);
    // Both tabs cross the renewal boundary and serialize against one shared head.
    for(const p of [page,second])await p.evaluate(()=>{const ActualDate=Date;globalThis.Date=class extends ActualDate{static now(){return ActualDate.now()+250000;}};});
    virtualNow+=250000;
    const maintained=await Promise.all([page.evaluate(()=>OTPandaSession.maintain()),second.evaluate(()=>OTPandaSession.maintain())]);assert.deepEqual(maintained,[true,true]);
    assert.equal((await page.evaluate(()=>OTPandaSession.read('/v1/manage/session'))).status,200);assert.equal((await second.evaluate(()=>OTPandaSession.read('/v1/manage/session'))).status,200);
    const c=await db.prepare('SELECT count(*) AS n FROM access_lineages WHERE device_id=(SELECT device_id FROM phone_exchange_outcomes)').first();assert.equal(c.n,1,'two tabs retain exactly one lineage');
    // Commit the successor in real D1 but drop the response before IDB head publish.
    await second.close();virtualNow+=850000;await page.evaluate(()=>{const Old=Date;globalThis.Date=class extends Old{static now(){return Old.now()+850000;}};});
    const beforeLost=await page.evaluate(()=>OTPandaPhoneRequester.create().withSession(async c=>(await c.read()).renewal.handleId));loseRenew=true;
    assert.equal(await page.evaluate(()=>OTPandaSession.maintain()),false);
    assert.equal(await page.evaluate(()=>OTPandaPhoneRequester.create().withSession(async c=>(await c.read()).renewal.handleId)),beforeLost,'reply loss leaves durable old head');
    await page.reload();await page.evaluate(()=>{const Actual=Date;globalThis.Date=class extends Actual{static now(){return Actual.now()+1100000;}};});await page.addScriptTag({content:src});await page.addScriptTag({content:readFileSync(client+'/tool/session-bootstrap.js','utf8')});await page.evaluate(()=>OTPandaSession.ready);
    assert.equal(await page.evaluate(()=>OTPandaSession.status()),'restored');assert.equal((await page.evaluate(()=>OTPandaSession.read('/v1/manage/session'))).status,200);
    assert.notEqual(await page.evaluate(()=>OTPandaPhoneRequester.create().withSession(async c=>(await c.read()).renewal.handleId)),beforeLost);
    console.log('COMMITTED_RENEWAL_REPLY_LOSS_FULL_RELOAD_REAL_D1_PASS');
    console.log('COMPLETED_RELOAD_AND_TWO_TAB_REAL_D1_PASS');
  }
  const redeemed=await db.prepare('SELECT device_id,delegation_id FROM phone_exchange_outcomes').first();
  await db.prepare("INSERT INTO phone_signin_delegations(delegation_id,request_id,owner_id,generation,approving_kind,approving_credential_id,created_at) SELECT 'orphan-del','orphan-request',owner_id,generation,approving_kind,approving_credential_id,created_at FROM phone_signin_delegations WHERE delegation_id=?1").bind(redeemed.delegation_id).run();
  await db.prepare("INSERT INTO device_sessions(device_id,owner_id,delegation_id,generation,client_kind,created_at,last_used_at,expires_at) SELECT 'orphan-device',owner_id,'orphan-del',generation,'web',created_at,last_used_at,expires_at FROM device_sessions WHERE device_id=?1").bind(redeemed.device_id).run();
  virtualNow+=660000;const phoneService=new PhoneSigninService(db,{clock:()=>Date.now()+virtualNow});
  await phoneService.cleanup({limit:100});
  assert.ok((await db.prepare("SELECT revoked_at FROM device_sessions WHERE device_id='orphan-device'").first()).revoked_at,'real D1 sweep marks never-redeemed orphan');
  assert.equal((await db.prepare('SELECT revoked_at FROM device_sessions WHERE device_id=?1').bind(redeemed.device_id).first()).revoked_at,null,'redeemed session stays active');
  await cleanupIdentity({db,clock:()=>Date.now()+virtualNow});await phoneService.cleanup({limit:100});
  assert.equal(await db.prepare("SELECT 1 FROM device_sessions WHERE device_id='orphan-device'").first(),null);
  assert.equal(await db.prepare("SELECT 1 FROM phone_signin_delegations WHERE delegation_id='orphan-del'").first(),null);


  if(!compiled){
    const oldAccess=await page.evaluate(()=>OTPandaSession.access());
    assert.equal(await page.evaluate(()=>OTPandaSession.logoutAndWait()),true,'actual outer phone-session logout confirms 204');
    assert.equal(await page.evaluate(()=>OTPandaSession.access()),undefined);
    assert.equal(await page.evaluate(()=>OTPandaPhoneRequester.create().withSession(c=>c.read())),undefined);
    const dead=await forward(new Request(API+'/v1/manage/session',{headers:{Origin:APP,Authorization:'Bearer '+oldAccess,'CF-Connecting-IP':'192.0.2.24'}}));assert.equal(dead.status,401);
    assert.notEqual((await db.prepare('SELECT revoked_at FROM device_sessions WHERE device_id=?1').bind(redeemed.device_id).first()).revoked_at,null);
    assert.equal((await db.prepare('SELECT revoked_at FROM device_sessions WHERE device_id=?1').bind(web.deviceId).first()).revoked_at,null,'other owner session not revoked');
    console.log('PHONE_WEB_SERVER_LOGOUT_REAL_D1_PASS');
  }
  console.log('LOCAL_QUERY_MAXIMA',JSON.stringify(perRoute));
 }finally{await browser.close();await proxy.dispose();await hubRuntime.dispose();}
});
