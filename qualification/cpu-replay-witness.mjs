import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync, statSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {checkCpu, parseTail} from './check-cpu.mjs';

const policy={allowedWarmOverruns:2};
const maxEvents=4096,maxMarkers=8192;
const requestName=/^r(?:[0-9]|1[01])$/;
const isolateName=/^i(?:0|[1-9][0-9]{0,3})$/;
const sha=/^[a-f0-9]{64}$/;
const sum=data=>createHash('sha256').update(data).digest('hex');
const tuple=(v,n)=>Array.isArray(v)&&v.length===n;
const optionalInteger=v=>v===null||Number.isSafeInteger(v);
const cpu=v=>typeof v==='number'&&Number.isFinite(v)&&v>=0;
const assertShape=(ok)=>assert.ok(ok,'Invalid or excessive replay witness');
const identity=v=>typeof v==='string'&&v.length>0&&v.length<=128;

// All raw data stays on the runner. Indexed aliases retain equality/inequality without publishing IDs.
// The tuple layout is deliberately fixed and holds no raw strings other than local aliases and hashes.
export function project(events,node,dart,digests) {
 assertShape(Array.isArray(events)&&events.length<=maxEvents&&Array.isArray(node)&&node.length===10&&Array.isArray(dart)&&dart.length===2);
 const requestAliases=new Map(),isolateAliases=new Map();
 const aliasIsolate=id=>{
  if(!identity(id))return null;
  if(!isolateAliases.has(id)){assertShape(isolateAliases.size<10000);isolateAliases.set(id,`i${isolateAliases.size}`);}
  return isolateAliases.get(id);
 };
 const projectRequest=r=>{
  assertShape(identity(r?.requestId)&&identity(r?.isolateId)&&Number.isSafeInteger(r?.requestOrdinal));
  if(!requestAliases.has(r.requestId))requestAliases.set(r.requestId,`r${requestAliases.size}`);
  return [requestAliases.get(r.requestId),aliasIsolate(r.isolateId),r.requestOrdinal];
 };
 const requests=[node.map(projectRequest),dart.map(projectRequest)];
 const matched=[];let matchingMarkers=0;
 for(const e of events){
  assertShape(e!==null&&typeof e==='object'&&!Array.isArray(e)&&Array.isArray(e.logs??[]));
  const markers=[];
  for(const l of e.logs??[]){
   assertShape(l!==null&&typeof l==='object'&&Array.isArray(l.message??[]));
   for(const m of l.message??[]){
    let v;try{v=JSON.parse(m);}catch{continue;}
    if(!v?.qualificationRequestId||!requestAliases.has(v.qualificationRequestId))continue;
    assertShape(++matchingMarkers<=maxMarkers);
    markers.push([requestAliases.get(v.qualificationRequestId),aliasIsolate(v.isolateId),Number.isSafeInteger(v.requestOrdinal)?v.requestOrdinal:null]);
   }
  }
  if(!markers.length)continue;
  matched.push([e.outcome==='ok',e.truncated===false,Array.isArray(e.exceptions)?e.exceptions.length:null,cpu(e.cpuTime)?e.cpuTime:null,markers]);
 }
 return {witness:{schema:1,digests,requests,totalEvents:events.length,matchingMarkers,events:matched},requestAliases,isolateAliases};
}

export function decodeWitness(w){
 assertShape(w&&typeof w==='object'&&!Array.isArray(w)&&Object.keys(w).sort().join(',')==='digests,events,matchingMarkers,requests,schema,totalEvents'&&w.schema===1);
 assertShape(tuple(w.digests,3)&&w.digests.every(v=>typeof v==='string'&&sha.test(v)));
 assertShape(tuple(w.requests,2)&&tuple(w.requests[0],10)&&tuple(w.requests[1],2));
 const requests=w.requests.flat().map(r=>{
  assertShape(tuple(r,3)&&typeof r[0]==='string'&&requestName.test(r[0])&&typeof r[1]==='string'&&isolateName.test(r[1])&&Number.isSafeInteger(r[2]));
  return {requestId:r[0],isolateId:r[1],requestOrdinal:r[2]};
 });
 const ids=new Set(requests.map(r=>r.requestId));
 assertShape(Number.isSafeInteger(w.totalEvents)&&Array.isArray(w.events)&&w.events.length<=w.totalEvents&&w.totalEvents<=maxEvents&&Number.isSafeInteger(w.matchingMarkers)&&w.matchingMarkers>=0&&w.matchingMarkers<=maxMarkers);
 let count=0;
 const events=w.events.map(e=>{
  assertShape(tuple(e,5)&&typeof e[0]==='boolean'&&typeof e[1]==='boolean'&&optionalInteger(e[2])&&(e[2]===null||e[2]>=0)&&(e[3]===null||cpu(e[3]))&&Array.isArray(e[4])&&e[4].length>0&&(count+=e[4].length)<=maxMarkers);
  const message=e[4].map(m=>{
   assertShape(tuple(m,3)&&ids.has(m[0])&&(m[1]===null||(typeof m[1]==='string'&&isolateName.test(m[1])))&&optionalInteger(m[2]));
   return JSON.stringify({qualificationRequestId:m[0],isolateId:m[1],requestOrdinal:m[2]});
  });
  return {outcome:e[0]?'ok':'not-ok',truncated:!e[1],exceptions:e[2]===null?null:e[2]===0?[]:[null],cpuTime:e[3],logs:[{message}]};
 });
 assertShape(count===w.matchingMarkers);
 return {requests,events};
}

const reasons=new Set(['Missing qualification requests','Missing request identity','Duplicate request IDs','Missing isolate identity','Missing request ordinal','Duplicate isolate ordinal','Incomplete isolate lifecycle','Isolate first-use classification missing','Duplicate tail event','Isolate correlation mismatch','Ordinal correlation mismatch','Worker runtime failed','Truncated tail event','Worker exception','Invalid CPU evidence','Missing correlated CPU evidence','Missing sufficient warm samples']);
function verdict(events,requests){
 try{return {pass:true,output:checkCpu(events,requests,policy)};}
 catch(error){
  // Node assert appends printable actual/expected values to mismatch messages. Those values can
  // include raw identities. Normalize only the verifier's allowlisted first-line classifications.
  const reason=error.message.split('\n',1)[0];
  assertShape(error.code==='ERR_ASSERTION'&&(reasons.has(reason)||/^Warm CPU exceeds budget: [0-9.e+, ms-]+$/.test(reason)));
  return {pass:false,reason};
 }
}
function normalize(result,req,iso){
 if(!result.pass)return result;
 const row=r=>({...r,requestId:req.get(r.requestId),isolateId:iso.get(r.isolateId)});
 const {warmOverruns,cold,coldOnlyIsolates,firstUseOverruns,...other}=result.output;
 return {pass:true,output:{...other,warmOverruns:warmOverruns.map(row),cold:cold.map(row),coldOnlyIsolates:coldOnlyIsolates.map(id=>iso.get(id)),firstUseOverruns:firstUseOverruns.map(row)}};
}
export function replay(w){
 const {requests,events}=decodeWitness(w);
 return verdict(events,requests);
}
export function buildWitness(raw,nodeFile,dartFile){
 const events=parseTail(raw),node=JSON.parse(nodeFile).results,dart=JSON.parse(dartFile).results;
 const p=project(events,node,dart,[sum(raw),sum(nodeFile),sum(dartFile)]);
 const original=normalize(verdict(events,[...node,...dart]),p.requestAliases,p.isolateAliases);
 // Round-trip the serialized artifact. The emitted witness is never trusted on the basis of the in-memory projection alone.
 const witness=JSON.parse(JSON.stringify(p.witness));
 const replayed=replay(witness);
 assert.deepEqual(replayed,original,'Original and replay verifier verdicts differ');
 return {witness,verdict:replayed};
}

function bounded(path,max){
 assertShape(statSync(path).size<=max);
 const raw=readFileSync(path);
 const text=raw.toString('utf8');
 assertShape(Buffer.from(text,'utf8').equals(raw));
 return text;
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
 if(process.argv[2]==='--replay'&&process.argv.length===4){
  const v=replay(JSON.parse(bounded(process.argv[3],1024*1024)));
  console.log(JSON.stringify(v));
  if(!v.pass)process.exitCode=1;
 } else {
  try{
   const {witness,verdict:v}=buildWitness(bounded('qualification/tail.jsonl',4*1024*1024),bounded('qualification/batch-result.json',128*1024),bounded('qualification/dart-result.json',128*1024));
   writeFileSync('qualification/cpu-replay-witness.json',JSON.stringify(witness)+'\n',{mode:0o600,flag:'wx'});
   if(!v.pass)process.exitCode=1;
  }catch{console.error('CPU witness could not be verified; no replay evidence.');process.exitCode=1;}
 }
}
