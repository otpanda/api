import {readFileSync,writeFileSync} from 'node:fs';
import {parseTail,checkCpu} from '../check-cpu.mjs';
// Diagnostics are written before policy enforcement. Missing evidence never becomes a passing sample.
export function diagnose(events,requests,{limit=10}={}){
 const index=new Map(),duplicates=[];
 for(const e of events)for(const l of e.logs??[])for(const m of l.message??[]){
  let v;try{v=JSON.parse(m);}catch{continue;}
  if(!v.qualificationRequestId)continue;
  if(index.has(v.qualificationRequestId))duplicates.push(v.qualificationRequestId);
  index.set(v.qualificationRequestId,{cpuMs:e.cpuTime,outcome:e.outcome,truncated:e.truncated,exceptions:e.exceptions,isolateId:v.isolateId,requestOrdinal:v.requestOrdinal});
 }
 const rows=requests.map(r=>{const e=index.get(r.requestId);return {...r,measured:!!e,...(e?{cpuMs:e.cpuMs,outcome:e.outcome,truncated:e.truncated,exceptions:e.exceptions,identityMatches:e.isolateId===r.isolateId&&e.requestOrdinal===r.requestOrdinal}:{})};});
 const kinds={};
 for(const r of rows){const k=kinds[r.kind]??={requests:0,measured:0,maxCpuMs:null,warmMaxCpuMs:null};k.requests++;if(!r.measured)continue;k.measured++;k.maxCpuMs=Math.max(k.maxCpuMs??0,r.cpuMs);if(r.requestOrdinal>1)k.warmMaxCpuMs=Math.max(k.warmMaxCpuMs??0,r.cpuMs);}
 return {expected:requests.length,measured:rows.filter(r=>r.measured).length,missing:rows.filter(r=>!r.measured).map(r=>({requestId:r.requestId,kind:r.kind,ordinal:r.requestOrdinal})),duplicates,observedWarmOverruns:rows.filter(r=>r.measured&&r.requestOrdinal>1&&r.cpuMs>limit),perEndpoint:kinds,rows};
}
export function summarize(events,requests,{limit=10}={}){
 const diagnostic=diagnose(events,requests,{limit});
 const base=checkCpu(events,requests,{limit});
 return {...base,perEndpoint:diagnostic.perEndpoint};
}
if(process.argv[1]?.endsWith('/phone/check.mjs')){
 const dir='qualification/phone/',result=JSON.parse(readFileSync(dir+'phone-result.json','utf8'));
 const events=parseTail(readFileSync(dir+'tail.jsonl','utf8'));
 const diagnostic=diagnose(events,result.results);
 writeFileSync(dir+'cpu-diagnostics.json',JSON.stringify(diagnostic,null,2));
 console.log(JSON.stringify({expected:diagnostic.expected,measured:diagnostic.measured,perEndpoint:diagnostic.perEndpoint,missingOrdinals:diagnostic.missing.map(r=>r.ordinal),observedWarmOverruns:diagnostic.observedWarmOverruns}));
 console.log(JSON.stringify(summarize(events,result.results)));
}
