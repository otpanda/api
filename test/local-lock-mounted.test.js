// Mounted-route coverage for local-lock recovery: the REAL edge host in front of the REAL identity runtime
// with a REAL android bearer session and a real passkey fixture. Not helper-only.
import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {PasskeySignupService} from '../src/passkey-signup.js';
import {AccountIdentityService} from '../src/account-identity.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {createIdentityEdgeHost} from '../src/identity-edge-host.js';
import {createIdentityRuntime} from '../src/identity-runtime.js';
import {authenticator} from './passkey-fixture.js';
const NOW=1_800_000_000_000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',G='a'.repeat(43);
async function world({nativeApi=true,clientKind='android'}={}){
 const db=database(),clock=()=>NOW,identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock}),a=authenticator();
 const {token}=await identity.issueEmailChallenge({purpose:'signup-email',email:'lock@example.invalid'});
 const c=await signup.begin({email:'lock@example.invalid',emailToken:token,binding:'b'}),account=await signup.finish({token:c.token,binding:'b',response:a.registration({expected:c.options.challenge})});
 const sessions=new DeviceSessionService(db,{clock}),d=await sessions.issue({proof:{...account,verifiedAt:NOW,purpose:'authenticate'},clientKind}),access=(await sessions.rotate(d.refresh,{clientKind})).access;
 const counts={auth:0,read:0,init:0};
 const host=createIdentityEdgeHost({nativeApi,resolveTrustedIngress:()=>'192.0.2.1',edgeAddress:{limit:async()=>({success:true})},
  edgeAuthGlobal:{limit:async()=>{counts.auth++;return{success:true};}},edgeReadGlobal:{limit:async()=>{counts.read++;return{success:true};}},
  initialize:async()=>{counts.init++;return createIdentityRuntime({db,keys:new Map(),activeKeyId:'x',trustedRequestKey:()=>'192.0.2.1',clock,native:{enabled:true}});}});
 const call=(step,value,{origin,bearer=access,method='POST'}={})=>host.fetch(new Request(API+'/v1/manage/local-lock/'+step,{method,headers:{...(origin?{Origin:origin}:{}),...(bearer?{Authorization:'Bearer '+bearer}:{}),'Content-Type':'application/json'},...(method==='POST'?{body:JSON.stringify(value)}:{})}));
 return {db,a,account,access,counts,call};
}
test('mounted: native android bearer completes begin and finish through the real edge host and runtime on the auth budget',async()=>{
 for(const intent of ['local-unlock-once','local-lock-disable']){
  const w=await world();try{
   const b=await w.call('begin',{intent,lockGeneration:G});assert.equal(b.status,200,intent);const c=await b.json();
   const response=w.a.assertion({expected:c.options.challenge,userHandle:w.account.ownerId});
   const f=await w.call('finish',{intent,lockGeneration:G,token:c.token,response});assert.equal(f.status,200,intent);
   const out=await f.json();assert.deepEqual(Object.keys(out).sort(),['deviceId','generation','intent','lockGeneration']);assert.equal(out.intent,intent);
   assert.equal(w.counts.auth,2);assert.equal(w.counts.read,0,'mutation ceremonies never use the read budget');
  }finally{w.db.sqlite.close();}
 }
});
test('mounted: any Origin header, GET, missing bearer and a web bearer are refused and never complete',async()=>{
 const web=await world({clientKind:'web'});try{
  assert.equal((await web.call('begin',{intent:'local-unlock-once',lockGeneration:G})).status,401,'web token is not an android session');
 }finally{web.db.sqlite.close();}
 const w=await world();try{
  const before=w.counts.init;
  assert.equal((await w.call('begin',{intent:'local-unlock-once',lockGeneration:G},{origin:APP})).status,403);
  assert.equal((await w.call('begin',{intent:'local-unlock-once',lockGeneration:G},{origin:'https://evil.test'})).status,403);
  assert.equal(w.counts.init,before,'origin refusal happens before initialization');
  assert.equal((await w.call('begin',null,{method:'GET'})).status,405);
  assert.equal((await w.call('begin',{intent:'local-unlock-once',lockGeneration:G},{bearer:null})).status,401);
  assert.equal((await w.call('begin',{intent:'local-unlock-once',lockGeneration:G},{bearer:'otpda_'+'A'.repeat(55)})).status,401);
  assert.equal((await w.call('other',{})).status,404,'only begin and finish are routed');
  const pre=await w.call('begin',null,{method:'OPTIONS',origin:APP});assert.equal(pre.status,403,'no browser preflight for a native-only route');
 }finally{w.db.sqlite.close();}
});
test('mounted: native API off keeps the route absent at the edge, before counters or initialization',async()=>{
 const w=await world({nativeApi:false});try{
  const r=await w.call('begin',{intent:'local-unlock-once',lockGeneration:G});assert.equal(r.status,404);
  assert.equal(w.counts.init,0);assert.equal(w.counts.auth,0);assert.equal(w.counts.read,0);
 }finally{w.db.sqlite.close();}
});
