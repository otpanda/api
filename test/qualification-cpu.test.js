import test from 'node:test';
import assert from 'node:assert/strict';
import {parseTail,checkCpu} from '../qualification/check-cpu.mjs';
const requests=Array.from({length:12},(_,i)=>({requestId:'id'+i,isolateId:'isolate-A',requestOrdinal:i+1}));
const event=(r,cpuTime=3)=>({cpuTime,outcome:'ok',truncated:false,exceptions:[],logs:[{message:[JSON.stringify({qualificationRequestId:r.requestId,isolateId:r.isolateId,requestOrdinal:r.requestOrdinal})]}]});
const base=()=>requests.map(r=>event(r));
test('complete cold and warm tail accepted, records cold overrun honestly',()=>{
 const e=base();e[0].cpuTime=15;const out=checkCpu(parseTail(e.map(x=>JSON.stringify(x,null,2)).join('\n')),requests);
 assert.equal(out.requests,12);assert.equal(out.maxCpuMs,15);assert.equal(out.maxWarmCpuMs,3);assert.equal(out.firstUseOverruns.length,1);assert.equal(out.firstUseOverruns[0].requestOrdinal,1);
});
test('by default any warm overrun fails (phone qualification keeps this)',()=>{const e=base();e[1].cpuTime=11;assert.throws(()=>checkCpu(e,requests),/Warm CPU/);});
test('one allowed warm overrun within 3x is recorded, not hidden as cold',()=>{const e=base();e[1].cpuTime=24;const out=checkCpu(e,requests,{allowedWarmOverruns:1});assert.equal(out.warmOverruns.length,1);assert.equal(out.warmOverruns[0].requestOrdinal,2);assert.equal(out.maxWarmCpuMs,24);});
test('warm overruns beyond one, or one above 3x, fail rather than reclassifying as cold',()=>{
 const two=base();two[1].cpuTime=11;two[2].cpuTime=11;assert.throws(()=>checkCpu(two,requests,{allowedWarmOverruns:1}),/Warm CPU/);
 const big=base();big[1].cpuTime=31;assert.throws(()=>checkCpu(big,requests,{allowedWarmOverruns:1}),/Warm CPU/);
 const edge=base();edge[1].cpuTime=30;assert.equal(checkCpu(edge,requests,{allowedWarmOverruns:1}).warmOverruns.length,1);
});
test('two allowed warm overruns within 3x pass; three, or one above 3x, fail',()=>{
 const two=base();two[1].cpuTime=11;two[2].cpuTime=13;const out=checkCpu(two,requests,{allowedWarmOverruns:2});assert.equal(out.warmOverruns.length,2);
 const three=base();three[1].cpuTime=11;three[2].cpuTime=11;three[3].cpuTime=11;assert.throws(()=>checkCpu(three,requests,{allowedWarmOverruns:2}),/Warm CPU/);
 const big=base();big[1].cpuTime=31;assert.throws(()=>checkCpu(big,requests,{allowedWarmOverruns:2}),/Warm CPU/);
});
test('actual runtime failure always fails, including cold',()=>{for(const bad of [{cpuTime:null},{cpuTime:'3'},{outcome:'exceededCpu'},{outcome:'exception'},{truncated:true},{exceptions:[{}]}])assert.throws(()=>checkCpu([{...base()[0],...bad},...base().slice(1)],requests));});
test('complete lifecycle requires warm follow-through and matching markers',()=>{
 const coldOnly=requests.map(r=>({...r,isolateId:r.requestId,requestOrdinal:1}));
 assert.throws(()=>checkCpu(coldOnly.map(r=>event(r)),coldOnly),/warm samples/);
 assert.throws(()=>checkCpu(base(),requests.map(r=>({...r,requestOrdinal:r.requestOrdinal+1}))),/Incomplete/);
 assert.throws(()=>checkCpu(base(),requests.map(r=>({...r,isolateId:'wrong'}))),/correlation/);
 assert.throws(()=>checkCpu(base(),requests.map(r=>({...r,requestOrdinal:1}))),/Duplicate isolate/);
 assert.throws(()=>checkCpu(base(),requests.map(r=>({...r,isolateId:undefined}))),/identity/);
});
test('missing, duplicate, partial tail fail closed',()=>{assert.throws(()=>checkCpu(base().slice(1),requests));assert.throws(()=>checkCpu([...base(),base()[0]],requests));assert.throws(()=>parseTail('{'));assert.throws(()=>parseTail('not json'));assert.throws(()=>checkCpu(base(),requests.slice(0,10)));});

test('independently routed cold-only isolates are recorded, not required to warm',()=>{const rs=requests.map((r,i)=>i<10?r:{...r,isolateId:'fresh'+i,requestOrdinal:1});const es=rs.map((r,i)=>event(r,i>=10?17:3));const out=checkCpu(es,rs);assert.equal(out.cold.length,3);assert.equal(out.coldOnlyIsolates.length,2);assert.equal(out.maxWarmCpuMs,3);});
