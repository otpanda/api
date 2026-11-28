import test from 'node:test';
import assert from 'node:assert/strict';
import {parseTail,checkCpu} from '../qualification/check-cpu.mjs';
const ids=Array.from({length:12},(_,i)=>'id'+i);
const event=(id,cpuTime=3)=>({cpuTime,outcome:'ok',truncated:false,exceptions:[],logs:[{message:[JSON.stringify({qualificationRequestId:id})]}]});
test('complete cold and warm tail accepted, preserves maximum',()=>{const e=ids.map(id=>event(id));e[0].cpuTime=9;assert.deepEqual(checkCpu(parseTail(e.map(x=>JSON.stringify(x,null,2)).join('\n')),ids),{requests:12,maxCpuMs:9,limitMs:10});});
test('cold overrun fails, not discarded as warmup',()=>{const e=ids.map(id=>event(id));e[0].cpuTime=15;assert.throws(()=>checkCpu(e,ids),/CPU exceeds/);});
test('missing, duplicate, unknown CPU and unsuccessful tail fail closed',()=>{const base=ids.map(id=>event(id));assert.throws(()=>checkCpu(base.slice(1),ids));assert.throws(()=>checkCpu([...base,base[0]],ids));for(const bad of [{cpuTime:null},{cpuTime:'3'},{outcome:'exceededCpu'},{truncated:true},{exceptions:[{}]}])assert.throws(()=>checkCpu([{...base[0],...bad},...base.slice(1)],ids));});
test('malformed/truncated tail and missing client request list fail',()=>{assert.throws(()=>parseTail('{'));assert.throws(()=>parseTail('not json'));assert.throws(()=>checkCpu(ids.map(id=>event(id)),ids.slice(0,10)));});
