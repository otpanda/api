import test from 'node:test';import assert from 'node:assert/strict';
import {summarize,diagnose} from '../qualification/phone/check.mjs';
const reqs=Array.from({length:14},(_,i)=>({kind:i%2?'renew':'read',status:200,requestId:'r'+i,isolateId:i<3?'a':'b',requestOrdinal:i<3?i+1:i-2,wallMs:1}));
const ev=(cpu,over={})=>reqs.map((r,i)=>({outcome:'ok',truncated:false,exceptions:[],cpuTime:typeof cpu==='function'?cpu(r,i):cpu,logs:[{message:[JSON.stringify({qualificationRequestId:r.requestId,isolateId:r.isolateId,requestOrdinal:r.requestOrdinal})]}],...over}));
test('warm within budget passes, cold overrun is recorded not hidden, per-endpoint summary',()=>{
 const s=summarize(ev((r)=>r.requestOrdinal===1?14:3),reqs);
 assert.equal(s.maxWarmCpuMs,3);assert.equal(s.firstUseOverruns.length,2);assert.equal(s.perEndpoint.read.requests+s.perEndpoint.renew.requests,14);});
test('a warm overrun fails',()=>assert.throws(()=>summarize(ev((r,i)=>i===8?11:2),reqs),/Warm CPU/));
test('a missing request fails',()=>assert.throws(()=>summarize(ev(2).slice(1),reqs),/Missing correlated/));
test('exceededCpu outcome fails',()=>assert.throws(()=>summarize(ev(2,{outcome:'exceededCpu'}),reqs),/runtime failed/));

test('diagnostics preserve missing requests and overruns before the strict gate throws',()=>{const events=ev((r,i)=>i===8?46:2).slice(1);const d=diagnose(events,reqs);assert.equal(d.measured,13);assert.equal(d.missing.length,1);assert.equal(d.observedWarmOverruns[0].cpuMs,46);assert.throws(()=>summarize(events,reqs));});
