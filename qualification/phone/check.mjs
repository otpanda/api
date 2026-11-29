import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {parseTail,checkCpu} from '../check-cpu.mjs';
// Joins Cloudflare tail cpuTime to every driver request by edge marker, applies the same per-isolate first-use policy as the
// common-horizon check (warm requests must be at most limit; cold overruns are recorded, never hidden), and summarises per endpoint.
export function summarize(events,requests,{limit=10}={}){
 const base=checkCpu(events,requests,{limit});
 const byId=new Map();
 for(const e of events)for(const l of e.logs??[])for(const m of l.message??[]){try{const v=JSON.parse(m);if(v.qualificationRequestId)byId.set(v.qualificationRequestId,e.cpuTime);}catch{}}
 const kinds={};
 for(const r of requests){const c=byId.get(r.requestId);const k=kinds[r.kind]??={n:0,maxCpuMs:0,warmMaxCpuMs:0,statuses:[]};k.n++;k.maxCpuMs=Math.max(k.maxCpuMs,c);if(r.requestOrdinal>1)k.warmMaxCpuMs=Math.max(k.warmMaxCpuMs,c);if(!k.statuses.includes(r.status))k.statuses.push(r.status);}
 return {...base,perEndpoint:kinds};
}
if(process.argv[1]?.endsWith('/phone/check.mjs')){
 const dir='qualification/phone/',result=JSON.parse(readFileSync(dir+'phone-result.json','utf8'));
 console.log(JSON.stringify(summarize(parseTail(readFileSync(dir+'tail.jsonl','utf8')),result.results)));
}
