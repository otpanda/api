import test from 'node:test';import assert from 'node:assert/strict';
import {createIdentityEdgeHost} from '../src/identity-edge-host.js';import {createBrowserWorkerAdapter} from '../src/browser-worker-adapter.js';import {createIdentityRuntime} from '../src/identity-runtime.js';
import {database} from './sqlite-helper.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',yes={limit:async()=>({success:true})};
const SYNC=['context','list','stepup-begin','enroll-begin','enroll-finish','enroll-grant-begin','link-grant','snapshot-begin','snapshot-finish','batch-begin','batch-finish','status-begin','status-finish','revoke-begin','revoke-finish','ready-begin','ready-finish'].map(o=>'/v1/manage/seed-sync/'+o);
const BATCH=['batch-begin','batch-finish','batch-outcome'].map(o=>'/v1/manage/totp/'+o),EXPORT=['export-begin','export-finish','export-list'].map(o=>'/v1/manage/totp/'+o);
const post=(p,h={})=>new Request(API+p,{method:'POST',headers:{'Content-Type':'application/json',...h},body:'{}'});
test('adapter: transfer and seed-sync paths always route (no readiness switches); legacy flag names are inert',async()=>{
 for(const env of [{},{TOTP_BATCH_IMPORT_ENABLED:'0',TOTP_EXPORT_ENABLED:'0',SEED_SYNC_ENABLED:'0',NATIVE_AUTH_ENABLED:'0'},{TOTP_BATCH_IMPORT_ENABLED:'1',TOTP_EXPORT_ENABLED:'1',SEED_SYNC_ENABLED:'1',NATIVE_AUTH_ENABLED:'1'}]){
  let touched=0;const a=createBrowserWorkerAdapter({resolveTrustedIngress:()=>{touched++;return '192.0.2.1';}});
  for(const p of [...BATCH,...EXPORT,...SYNC]){const r=await a.fetch(post(p),{...env},{});
   assert.notEqual(r.status,404,p+' must route: '+JSON.stringify(env));}}});
test('edge host: seed-sync is native only, never any Origin, auth budget and never the read budget; transfer paths use the auth budget',async()=>{
 for(const p of [...SYNC,...BATCH,...EXPORT]){let auth=0,read=0,init=0;const mk=n=>createIdentityEdgeHost({nativeApi:n,resolveTrustedIngress:()=>'192.0.2.1',edgeAddress:yes,edgeAuthGlobal:{limit:async()=>{auth++;return{success:true};}},edgeReadGlobal:{limit:async()=>{read++;return{success:true};}},initialize:async()=>{init++;return{fetch:async()=>new Response('{}',{status:200})};}});
  const sync=SYNC.includes(p);
  if(sync){assert.equal((await mk(false).fetch(post(p))).status,404,p);assert.equal((await mk(true).fetch(post(p,{Origin:APP}))).status,403,p);assert.equal((await mk(true).fetch(new Request(API+p,{method:'OPTIONS',headers:{Origin:APP,'Access-Control-Request-Method':'POST'}}))).status,403,p);assert.equal(init,0);}
  assert.equal((await mk(true).fetch(post(p,{Authorization:'Bearer x'}))).status,200,p);assert.equal(auth,1,p);assert.equal(read,0,p);}
});
test('runtime: seed-sync and transfer handlers are always mounted (no readiness switches)',async()=>{
 const db=database();const base={db,keys:{},activeKeyId:'k',trustedRequestKey:()=>'a',native:{assetFingerprints:[],googleAudiences:[]}};
 const code=async(rt,p)=>(await rt.fetch(post(p,{Authorization:'Bearer x'}),{clientAddress:'t'})).status;
 const rt=createIdentityRuntime(base);
 for(const p of [...SYNC,...BATCH,...EXPORT])assert.notEqual(await code(rt,p),404,'always routed '+p);});
test('auth-only production entry: every seed-sync op passes the outer path allowlist (regression: enroll-grant-begin 404)',async()=>{
 const {createAuthOnlyWorker}=await import('../src/auth-only-worker.js');
 const db=database(),yes={limit:async()=>({success:true})};
 const outer=createAuthOnlyWorker({});
 const env={DEPLOYMENT_STAGE:'auth-only',DB:db,IDENTITY_ADDRESS_LIMIT:yes,IDENTITY_AUTH_GLOBAL_LIMIT:yes,IDENTITY_READ_GLOBAL_LIMIT:yes};
 try{
  for(const p of SYNC){const r=post(p,{Authorization:'Bearer x','CF-Connecting-IP':'192.0.2.1'});
   Object.defineProperty(r,'cf',{value:{colo:'LHR',httpProtocol:'HTTP/2',tlsVersion:'TLSv1.3'}});
   const res=await outer.fetch(r,env);
   assert.notEqual(res.status,404,'auth-only entry must route '+p);}
 }finally{db.sqlite.close();}
});
