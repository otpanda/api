import{readFileSync,writeFileSync}from'node:fs';
import {responseEvidence,rememberResponse,recordFirstFailure,firstFailureRow} from './common-horizon-diagnostics.mjs';
const stage='node-batch';
// Cloudflare's own error pages name a numeric code ("error code: 1101"). That number is the only
// thing ever taken from a body here: it is categorical, it carries no reflected URL and no fixture
// prefix, and it says which edge error answered. Anything else is 'none'.
const edgeCode=body=>{const m=/error code:\s*(\d{4})/i.exec(body);return m?Number(m[1]):'none';};
let attempt=0,recorded=false;
function fail(response,detail){
 const evidence=responseEvidence(response,detail);
 recorded=true;recordFirstFailure(firstFailureRow(stage,attempt||1,evidence));
 throw Error(JSON.stringify({stage,ordinal:attempt||1,...evidence}));
}
try{
 const fixture=JSON.parse(readFileSync(new URL('./fixture.json',import.meta.url),'utf8'));
 const results=[],base=process.argv[2];
 // Cold batch first, then first ordinary session and warm batch on same isolate.
 for(const kind of ['batch','future30','future60','session','future30','future60',...Array(4).fill('batch')]){
  const q=new URLSearchParams({window:'600'});if(kind==='future30')q.set('from','30');if(kind==='future60')q.set('from','60');for(const id of fixture.ids.slice(0,10))q.append('entry',id);
  let response;attempt++;
  // One request per step, in the original order. A redirect is never followed: it is a classified failure.
  // The request is read-only, so a route that answers a brief Cloudflare 404 is retried rather than
  // measured: on 2026-12-24 the fifth request of a run got that 404 after four good ones, which no
  // readiness wait before the first request can prevent. A 404 that survives three retries is still a
  // failure, and nothing here ever replays a mutating call.
  let text,data,transient=0;
  for(;;){
   try{response=await fetch(base+(kind==='session'?'/v1/manage/session':'/v1/manage/totp-codes?'+q),{headers:{Authorization:'Bearer '+fixture.access},redirect:'manual'});}
   catch{fail(undefined,{failure:'transport'});}
   try{text=await response.text();}catch{fail(response,{failure:'body-read'});}
   let parsed;try{parsed=JSON.parse(text);}catch{
    if(response.status===404&&transient<3){transient++;console.log(JSON.stringify({kind,transientRetry:transient,status:response.status}));await new Promise(r=>setTimeout(r,3000));continue;}
    // A 5xx that is not JSON is the edge answering instead of the Worker: an error page, not a
    // verdict. The fixture's own failure is a JSON 500, so it never reaches this branch. The
    // request is read-only, but the run's own timing and isolate identity mean nothing after an
    // edge error, so the step retries the whole attempt against a fresh database and Worker.
    // Exit 75 carries that request; every other exit is a verdict and gets no second go.
    if(response.status>=500){console.error(JSON.stringify({stage,transient:'edge-5xx',status:response.status,edgeCode:edgeCode(text)}));process.exit(75);}
    fail(response,{reason:text.length===0?'empty-body':'invalid-json',empty:text.length===0});
   }
   data=parsed;break;
  }
  if(response.status!==200)fail(response,{empty:text.length===0});
  // A 200 envelope must be a plain object with a plain body object, matching the Dart client: a top-level array is
  // not an envelope, and an array body is not a body. Both are malformed responses, never a raw exception.
  if(!data||typeof data!=='object'||Array.isArray(data))fail(response,{reason:'invalid-json'});
  if(!data.body||typeof data.body!=='object'||Array.isArray(data.body))fail(response,{reason:'missing-envelope'});
  const r={kind,requestId:data.requestId,isolateId:data.isolateId,requestOrdinal:data.requestOrdinal,status:data.status,d1Queries:data.queryCount,wallMs:data.wallMs,totalCodes:data.body.totalCodes};results.push(r);
  const observed=rememberResponse(r);
  // The original rows remain local for the CPU verifier; CI logs only safe scalars.
  const measure=value=>Number.isFinite(value)&&value>=0?value:null;
  console.log(JSON.stringify({kind,...observed,status:response.status,d1Queries:measure(r.d1Queries),wallMs:measure(r.wallMs),totalCodes:measure(r.totalCodes)}));
  await new Promise(resolve=>setTimeout(resolve,1000));
 }
 writeFileSync('qualification/batch-result.json',JSON.stringify({scope:'Cold encrypted TOTP batch first, first ordinary session second, warm batch repeat third. Wall stage durations are not CPU. Tail request IDs correlate actual CPU.',results},null,2));
}catch(error){
 // A failure before any request leaves the run unattempted; anything else that escaped classification is still bounded.
 if(!recorded){const evidence=responseEvidence(undefined,{failure:attempt?'unclassified':'no-attempt'});recordFirstFailure(firstFailureRow(stage,attempt||1,evidence));}
 throw error;
}
