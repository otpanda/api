import test from 'node:test';import assert from 'node:assert/strict';import http from 'node:http';import {spawn} from 'node:child_process';
const now=Date.UTC(2026,10,28,17,30),A='a04834f19f0dfd5dc4eb47515d15478d',sha='a'.repeat(40);let mode={},calls=[];
const srv=http.createServer((q,r)=>{calls.push(q.method+' '+q.url);q.resume();q.on('end',()=>{r.setHeader('content-type','application/json');if(mode.denied){r.statusCode=403;return r.end('{}');}if(q.url.endsWith('/observability/usage/limit')){if(mode.planDenied){r.statusCode=403;return r.end('{}');}if(mode.planRedirect){r.statusCode=302;r.setHeader('location','/accounts/unsafe');return r.end('{}');}return r.end(JSON.stringify(mode.planBody??{success:true,errors:[],result:{plan:'free'}}));}if(q.url.split('?')[0].endsWith('/subscriptions')){if(mode.subsDenied){r.statusCode=403;return r.end('{}');}return r.end(JSON.stringify({success:true,result:mode.subs??[],...(mode.planPage!=null?{result_info:mode.planPage}:{})}));}r.end(JSON.stringify(q.url==='/graphql'?{data:{viewer:{accounts:[{d1AnalyticsAdaptiveGroups:mode.bad?[{sum:{rowsRead:null,rowsWritten:0}}]:[{sum:{rowsRead:mode.reads??1000,rowsWritten:mode.writes??1000}}]}]}}}:{success:true,result:mode.noProd?[]:[{uuid:'626cd908-0951-49cf-92a2-9a54cbbb40a8'},...Array.from({length:mode.extra??0},(_,i)=>({uuid:String(i)}))]}));});});
await new Promise(r=>srv.listen(0,'127.0.0.1',r));
function run(over={}){return new Promise(resolve=>{const c=spawn(process.execPath,['qualification/release-gate.mjs'],{env:{PATH:process.env.PATH,CLOUDFLARE_ACCOUNT_ID:A,CLOUDFLARE_API_TOKEN:'ci-test-fake-token',CF_API_BASE:'http://127.0.0.1:'+srv.address().port+'/',GITHUB_EVENT_NAME:'release',GITHUB_RUN_ATTEMPT:'1',GITHUB_SHA:sha,GATE_TEST_NOW:String(now),...over}});let text='';c.stdout.on('data',x=>text+=x);c.stderr.on('data',x=>text+=x);c.on('close',code=>resolve({code,text}));});}
test('release gate reads the plan itself and bounds read-only live reserve',async()=>{try{
 let r=await run();assert.equal(r.code,0,r.text);assert.ok(calls.every(x=>x==='POST /graphql'||x.startsWith('GET /accounts/')));assert.ok(!r.text.includes(A));assert.match(r.text,/"plan":"subscriptions"/);
 for(const over of [{GITHUB_RUN_ATTEMPT:'2'},{GITHUB_EVENT_NAME:'push'},{GATE_TEST_NOW:String(Date.UTC(2026,10,28,23,55))}])assert.equal((await run(over)).code,1);
 mode={subs:[{rate_plan:{public_name:'Workers Free',id:'workers_free'}}]};assert.equal((await run()).code,0,'free rows pass');
 mode={subs:[{rate_plan:{public_name:'Workers Paid',id:'workers_paid'}}]};r=await run();assert.equal(r.code,1);assert.match(r.text,/non-free/);assert.equal((await run({RELEASE_PLAN:'workers-free'})).code,1,'static variable never overrides a readable paid plan');
 mode={subsDenied:true};assert.equal((await run()).code,1,'unreadable plan without the static variable stops');assert.equal((await run({RELEASE_PLAN:'workers-paid'})).code,1);r=await run({RELEASE_PLAN:'workers-free'});assert.equal(r.code,0,r.text);assert.match(r.text,/"plan":"RELEASE_PLAN"/);
 mode={};
 mode={writes:41760,reads:1370000};assert.equal((await run()).code,0,'owner-approved current usage has bounded headroom');
 mode={writes:71760};r=await run();assert.equal(r.code,1);assert.match(r.text,/insufficient free reserve: writes/);assert.match(r.text,/"writes":71760/);assert.match(r.text,/"writes":10000/);
 mode={writes:70000,reads:3900000};assert.equal((await run()).code,0,'inclusive exact reserve unchanged');
 for(const m of [{denied:true,subsDenied:true},{bad:true},{noProd:true},{writes:79000},{reads:3999999},{extra:7}]){mode=m;assert.equal((await run()).code,1,JSON.stringify(m));}
 {const T='ff51fc5d6d33158b991f803fc5d77515';mode={noProd:true};assert.equal((await run({CLOUDFLARE_ACCOUNT_ID:T})).code,0,'test account has no production database to find');assert.equal((await run({CLOUDFLARE_ACCOUNT_ID:T,GITHUB_EVENT_NAME:'workflow_dispatch'})).code,0,'manual dispatch is allowed on the test account');assert.equal((await run({GITHUB_EVENT_NAME:'workflow_dispatch'})).code,1,'manual dispatch is refused on production');assert.equal((await run({CLOUDFLARE_ACCOUNT_ID:'0'.repeat(32)})).code,1,'unknown account refused');}
 // A release context may run against the replacement account: it is the test account the hand dispatch
 // qualifies, so a published release reads the same live state a dispatch would.
 {const before=calls.length;mode={noProd:true};const r=await run({CLOUDFLARE_ACCOUNT_ID:'32411d7c6c83dcb3cdf2d0b0d0bc1d5d',GITHUB_EVENT_NAME:'release',RELEASE_PLAN:'workers-free'});
  assert.equal(r.code,0,'release on the replacement account is admitted');
  assert.ok(calls.length>before,'release on the replacement account reads live provider state');}
 {const before=calls.length;const r=await run({CLOUDFLARE_ACCOUNT_ID:'0'.repeat(32),GITHUB_EVENT_NAME:'release',RELEASE_PLAN:'workers-free'});
  assert.equal(r.code,1);assert.deepEqual(calls.slice(before),[],'an unknown account is still refused before any provider request');}
 // The replacement account never falls back to the static plan: an unreadable or paid plan stops it on
 // a release exactly as it does on a hand dispatch.
 for(const ev of ['release','workflow_dispatch']){
  mode={planDenied:true};let r=await run({CLOUDFLARE_ACCOUNT_ID:'32411d7c6c83dcb3cdf2d0b0d0bc1d5d',GITHUB_EVENT_NAME:ev,RELEASE_PLAN:'workers-free'});
  assert.equal(r.code,1,ev+': unreadable plan on the replacement account stops');assert.match(r.text,/authenticated account plan unreadable/);
  mode={planBody:{success:true,errors:[],result:{plan:'paid'}}};r=await run({CLOUDFLARE_ACCOUNT_ID:'32411d7c6c83dcb3cdf2d0b0d0bc1d5d',GITHUB_EVENT_NAME:ev,RELEASE_PLAN:'workers-free'});
  assert.equal(r.code,1,ev+': a paid plan on the replacement account stops');assert.match(r.text,/affirmative Workers Free proof missing/);
 }
 mode={};
 const manual={CLOUDFLARE_ACCOUNT_ID:'32411d7c6c83dcb3cdf2d0b0d0bc1d5d',GITHUB_EVENT_NAME:'workflow_dispatch',RELEASE_PLAN:'workers-free'};
 for(const [scenario,why] of [
  [{planDenied:true},/authenticated account plan unreadable/],
  [{planRedirect:true},/authenticated account plan unreadable/],
  [{planBody:{success:true,errors:[],result:[]}},/authenticated account plan unreadable/],
  [{planBody:{success:true,errors:[{}],result:{plan:'free'}}},/authenticated account plan unreadable/],
  [{planBody:{success:false,errors:[],result:{plan:'free'}}},/authenticated account plan unreadable/],
  [{planBody:{success:true,errors:[],result:{plan:'paid'}}},/affirmative Workers Free proof missing/],
  [{planBody:{success:true,errors:[],result:{plan:'enterprise'}}},/affirmative Workers Free proof missing/],
 ]){
  mode=scenario;
  const before=calls.length;const refusal=await run(manual);
  assert.equal(refusal.code,1);assert.match(refusal.text,why);
  assert.deepEqual(calls.slice(before),['GET /accounts/'+manual.CLOUDFLARE_ACCOUNT_ID+'/observability/usage/limit'],'closed before capacity reads and did not follow redirect');
 }
 mode={subsDenied:true};const before=calls.length;r=await run(manual);assert.equal(r.code,0);assert.match(r.text,/"plan":"observability-usage-limit"/);assert.ok(!calls.slice(before).some(x=>x.includes('/subscriptions')));
 }finally{srv.close();}});
