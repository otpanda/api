import test from 'node:test';import assert from 'node:assert/strict';import http from 'node:http';import {spawn} from 'node:child_process';
const now=Date.UTC(2026,10,28,17,30),A='a04834f19f0dfd5dc4eb47515d15478d',sha='a'.repeat(40);let mode={},calls=[];
const srv=http.createServer((q,r)=>{calls.push(q.method+' '+q.url);q.resume();q.on('end',()=>{r.setHeader('content-type','application/json');if(mode.denied){r.statusCode=403;return r.end('{}');}r.end(JSON.stringify(q.url==='/graphql'?{data:{viewer:{accounts:[{d1AnalyticsAdaptiveGroups:mode.bad?[{sum:{rowsRead:null,rowsWritten:0}}]:[{sum:{rowsRead:mode.reads??1000,rowsWritten:mode.writes??1000}}]}]}}}:{success:true,result:mode.noProd?[]:[{uuid:'626cd908-0951-49cf-92a2-9a54cbbb40a8'},...Array.from({length:mode.extra??0},(_,i)=>({uuid:String(i)}))]}));});});
await new Promise(r=>srv.listen(0,'127.0.0.1',r));
const obs={plan:'workers-free',sha,at:new Date(now).toISOString(),reads:94000,writes:13640,databases:1};
function run(over={},ob=obs){return new Promise(resolve=>{const c=spawn(process.execPath,['qualification/release-gate.mjs'],{env:{PATH:process.env.PATH,CLOUDFLARE_ACCOUNT_ID:A,CLOUDFLARE_API_TOKEN:'ci-test-fake-token',CF_API_BASE:'http://127.0.0.1:'+srv.address().port+'/',GITHUB_EVENT_NAME:'release',GITHUB_RUN_ATTEMPT:'1',GITHUB_SHA:sha,GATE_TEST_NOW:String(now),RELEASE_FREE_OBSERVATION:JSON.stringify(ob),...over}});let text='';c.stdout.on('data',x=>text+=x);c.stderr.on('data',x=>text+=x);c.on('close',code=>resolve({code,text}));});}
test('release gate bounds fresh observation and read-only live reserve',async()=>{try{
 let r=await run();assert.equal(r.code,0,r.text);assert.ok(calls.every(x=>x==='POST /graphql'||x.startsWith('GET /accounts/')));assert.ok(!r.text.includes(A));
 for(const over of [{GITHUB_RUN_ATTEMPT:'2'},{GITHUB_EVENT_NAME:'push'},{RELEASE_FREE_OBSERVATION:''},{GITHUB_SHA:'b'.repeat(40)},{GATE_TEST_NOW:String(now+1800001)}])assert.equal((await run(over)).code,1);
 for(const ob of [{...obs,plan:'workers-paid'},{...obs,at:'bad'},{...obs,writes:75000},{...obs,databases:8},{...obs,reads:-1}])assert.equal((await run({},ob)).code,1);
 mode={writes:41760,reads:1370000};assert.equal((await run()).code,0,'owner-approved current usage has bounded headroom');
 mode={writes:71760};r=await run();assert.equal(r.code,1);assert.match(r.text,/insufficient free reserve: writes/);assert.match(r.text,/\"writes\":71760/);assert.match(r.text,/\"writes\":10000/);
 mode={writes:70000,reads:3900000};assert.equal((await run()).code,0,'inclusive exact reserve unchanged');
 for(const m of [{denied:true},{bad:true},{noProd:true},{writes:79000},{reads:3999999},{extra:7}]){mode=m;assert.equal((await run()).code,1,JSON.stringify(m));}
 }finally{srv.close();}});
