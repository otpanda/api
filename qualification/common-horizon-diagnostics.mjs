import { appendFileSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { parseTail } from './check-cpu.mjs';

const evidencePath='qualification/common-horizon-observed.jsonl';
const failurePath='qualification/common-horizon-first-failure.json';
const maxEvidenceBytes=8192, maxTailBytes=2*1024*1024, maxFailureBytes=1024;
const uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const ray=/^[a-f0-9]{16}(?:-[A-Z]{3})?$/;
const mediaTypes='(?:empty|html|json|text|other)';
// Fixed vocabulary. A failure row carries one of these strings and nothing free-form.
const responseClasses=new RegExp(`^(?:no-attempt|no-response|unclassified-error|unknown-response|body-read/${mediaTypes}|http-[1-5][0-9]{2}/${mediaTypes}|malformed-200/${mediaTypes}/(?:empty-body|invalid-json|missing-envelope))$`);
const reasons=new Set(['empty-body','invalid-json','missing-envelope']);
const stages=new Set(['node-batch','dart-batch']);
const invalidFailure=()=>({stage:'unknown',ordinal:0,responseClass:'invalid-record',providerRequestId:null});
// Only a primitive string may reach a RegExp test. An array or object would be coerced by String(value) and
// could smuggle a value past the pattern, so it is refused before the test rather than after it.
const asRay=value=>typeof value==='string'&&ray.test(value)?value:null;

function mediaOf(response,empty) {
 const raw=response?.headers.get('content-type');
 const type=(typeof raw==='string'?raw:'').split(';',1)[0].trim().toLowerCase();
 return empty?'empty':type==='text/html'?'html':type==='application/json'?'json':type==='text/plain'?'text':'other';
}

// Bounded classification of one failed request: a fixed class, plus a Cloudflare Ray only when it has the
// provider's shape. No status text, body, header value, exception string or URL can pass through.
export function responseEvidence(response,{failure,reason,empty=false}={}) {
 const id=response?.headers.get('cf-ray');
 const status=response?.status, media=mediaOf(response,empty);
 let responseClass;
 if(failure==='no-attempt')responseClass='no-attempt';
 else if(failure==='transport')responseClass='no-response';
 else if(failure==='body-read')responseClass=`body-read/${media}`;
 else if(failure==='unclassified')responseClass='unclassified-error';
 else if(Number.isInteger(status)&&status>=100&&status<=599)
  responseClass=status===200?`malformed-200/${media}/${reasons.has(reason)?reason:'invalid-json'}`:`http-${status}/${media}`;
 else responseClass='unknown-response';
 return {responseClass,providerRequestId:asRay(id)};
}

export function firstFailureRow(stage,ordinal,evidence) {
 return {
  stage:stages.has(stage)?stage:'unknown',
  ordinal:Number.isSafeInteger(ordinal)&&ordinal>=1&&ordinal<=10?ordinal:0,
  responseClass:typeof evidence?.responseClass==='string'&&responseClasses.test(evidence.responseClass)?evidence.responseClass:'unknown-response',
  providerRequestId:asRay(evidence?.providerRequestId),
 };
}

// One row, first failure only, kept apart from the CPU results. A write here can never decide a verdict.
export function recordFirstFailure(row) {
 try { writeFileSync(failurePath,JSON.stringify(row)+'\n',{mode:0o600,flag:'wx'}); } catch {}
 return row;
}

function identity(r) {
 return r&&typeof r.requestId==='string'&&uuid.test(r.requestId)&&typeof r.isolateId==='string'&&uuid.test(r.isolateId)&&
  Number.isSafeInteger(r.requestOrdinal)&&r.requestOrdinal>=1?{requestId:r.requestId,isolateId:r.isolateId,requestOrdinal:r.requestOrdinal}:null;
}

export function rememberResponse(row) {
 const value=identity(row);
 if(!value)return null;
 // A diagnostic write can never decide a qualification verdict.
 try { appendFileSync(evidencePath,JSON.stringify(value)+'\n',{mode:0o600}); } catch {}
 return value;
}

export function tailHealth(observed, text) {
 if(!text?.trim())return {tailHealth:'empty',correlatedResponses:0};
 let events;
 try { events=parseTail(text); } catch { return {tailHealth:'invalid',correlatedResponses:0}; }
 const responses=new Map(),duplicates=new Set(),matches=new Map();
 for(const candidate of observed){
  const r=identity(candidate); if(!r)continue;
  if(responses.has(r.requestId))duplicates.add(r.requestId);
  responses.set(r.requestId,r);
 }
 for(const event of events){
  for(const entry of Array.isArray(event?.logs)?event.logs:[]){
   for(const message of Array.isArray(entry?.message)?entry.message:[]){
    if(typeof message!=='string'||message.length>512)continue;
    let marker; try { marker=JSON.parse(message); } catch { continue; }
    const expected=responses.get(marker?.qualificationRequestId);
    if(!expected)continue;
    const seen=matches.get(expected.requestId)??[];
    seen.push(marker.isolateId===expected.isolateId&&marker.requestOrdinal===expected.requestOrdinal&&event.outcome==='ok'&&
     event.truncated===false&&Array.isArray(event.exceptions)&&event.exceptions.length===0&&Number.isFinite(event.cpuTime)&&event.cpuTime>=0);
    matches.set(expected.requestId,seen);
   }
  }
 }
 const count=[...matches].filter(([id,seen])=>!duplicates.has(id)&&seen.length===1&&seen[0]).length;
 return {tailHealth:count?'correlated':'unverified',correlatedResponses:count};
}

function readBounded(path,limit) {
 try { return statSync(path).size<=limit?readFileSync(path,'utf8'):null; }
 catch { return null; }
}

// Re-read a row written by a client and admit it only in the exact allowlisted shape. A malformed record is
// reported as invalid-record; it never throws. A null firstFailure means no client wrote a row (for example the
// job stopped before either client ran, or both clients succeeded). It is not proof that no request was attempted.
function readFirstFailure() {
 if(!existsSync(failurePath))return null;
 const raw=readBounded(failurePath,maxFailureBytes);
 if(raw===null)return invalidFailure();
 let row;
 try { row=JSON.parse(raw.trim()); } catch { return invalidFailure(); }
 if(!row||typeof row!=='object'||Array.isArray(row))return invalidFailure();
 if(Object.keys(row).sort().join(',')!=='ordinal,providerRequestId,responseClass,stage')return invalidFailure();
 if(typeof row.stage!=='string'||!stages.has(row.stage)||!Number.isSafeInteger(row.ordinal)||row.ordinal<1||row.ordinal>10)return invalidFailure();
 if(typeof row.responseClass!=='string'||!responseClasses.test(row.responseClass))return invalidFailure();
 if(!(row.providerRequestId===null||asRay(row.providerRequestId)!==null))return invalidFailure();
 return {stage:row.stage,ordinal:row.ordinal,responseClass:row.responseClass,providerRequestId:row.providerRequestId};
}

function report() {
 const raw=readBounded('qualification/tail.jsonl',maxTailBytes);
 const evidence=readBounded(evidencePath,maxEvidenceBytes);
 let observed=[];
 if(evidence){
  try { observed=evidence.trim().split('\n').map(line=>JSON.parse(line)); }
  catch { observed=[]; }
 }
 const measured=raw===null?{tailHealth:'unavailable',correlatedResponses:0}:tailHealth(observed,raw);
 let tailStderr='unavailable';
 try { tailStderr=statSync('qualification/tail-errors.txt').size?'nonempty':'empty'; } catch {}
 // tailPositive restates the only positive state: a missing, empty or unreadable Tail is never a pass.
 const summary={...measured,tailPositive:measured.tailHealth==='correlated',tailStderr,firstFailure:readFirstFailure()};
 writeFileSync('qualification/common-horizon-diagnostics-result.json',JSON.stringify(summary)+'\n',{mode:0o600});
 console.log(JSON.stringify(summary));
}

if(process.argv[1]?.endsWith('/common-horizon-diagnostics.mjs'))report();
