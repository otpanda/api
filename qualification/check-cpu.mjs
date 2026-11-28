import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';

// Wrangler tail emits adjacent pretty-printed JSON objects, not JSON lines.
// Parse balanced objects without evaluating data or accepting a truncated tail.
export function parseTail(text) {
 const result=[];let depth=0,start=-1,quoted=false,escape=false;
 for(let i=0;i<text.length;i++){
  const c=text[i];
  if(quoted){if(escape)escape=false;else if(c==='\\')escape=true;else if(c==='"')quoted=false;continue;}
  if(c==='"'){quoted=true;continue;}
  if(c==='{'){if(depth===0)start=i;depth++;}
  else if(c==='}'){if(--depth<0)throw Error('Invalid tail');if(depth===0){result.push(JSON.parse(text.slice(start,i+1)));start=-1;}}
  else if(depth===0&&!/\s/.test(c))throw Error('Unexpected tail text');
 }
 assert.equal(depth,0,'Incomplete tail');assert.equal(quoted,false,'Incomplete tail string');
 return result;
}
export function checkCpu(events,requestIds,{limit=10}={}) {
 assert.ok(requestIds.length>=12,'Missing qualification requests');
 assert.equal(new Set(requestIds).size,requestIds.length,'Duplicate request IDs');
 const found=new Map();
 for(const e of events){
  const ids=(e.logs??[]).flatMap(l=>(l.message??[]).flatMap(m=>{try{const v=JSON.parse(m);return v.qualificationRequestId?[v.qualificationRequestId]:[];}catch{return [];}}));
  for(const id of ids){
   if(!requestIds.includes(id))continue;
   assert.ok(!found.has(id),'Duplicate tail event');
   assert.equal(e.outcome,'ok','Worker runtime failed');
   assert.equal(e.truncated,false,'Truncated tail event');
   assert.ok(Array.isArray(e.exceptions)&&e.exceptions.length===0,'Worker exception');
   assert.ok(Number.isFinite(e.cpuTime)&&e.cpuTime>=0&&e.cpuTime<=limit,'CPU exceeds Free budget: '+e.cpuTime+'ms');
   found.set(id,e.cpuTime);
  }
 }
 assert.equal(found.size,requestIds.length,'Missing correlated CPU evidence');
 return {requests:found.size,maxCpuMs:Math.max(...found.values()),limitMs:limit};
}
if(process.argv[1]?.endsWith('/check-cpu.mjs')){
 const result=JSON.parse(readFileSync('qualification/batch-result.json','utf8'));
 const dart=JSON.parse(readFileSync('qualification/dart-result.json','utf8'));
 assert.equal(result.results.length,10,'Missing Node requests');
 assert.equal(dart.results.length,2,'Missing Dart requests');
 result.results.push(...dart.results);
 console.log(JSON.stringify(checkCpu(parseTail(readFileSync('qualification/tail.jsonl','utf8')),result.results.map(r=>r.requestId))));
}
