// Isolated synthetic phone-API qualification. Wraps the ACTUAL deployed entry (createAuthOnlyWorker: outer routes, adapter,
// edge host, rate-limit bindings, real clock). Reachable only under a random path prefix. Synthetic data only, never imported by production.
import {createAuthOnlyWorker} from '../../src/auth-only-worker.js';
import {startupWarmStatus} from '../../src/startup-warm.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',worker=createAuthOnlyWorker();
let isolateId,ordinal=0;
export default {async fetch(request,env,ctx){
 const u=new URL(request.url),prefix='/'+env.FIXTURE_PREFIX;
 if(!u.pathname.startsWith(prefix+'/'))return new Response(null,{status:404});
 const requestId=crypto.randomUUID(),isolate=isolateId??=crypto.randomUUID(),n=++ordinal;
 // One marker per request; wrangler tail cpuTime is joined to it by id.
 console.log(JSON.stringify({qualificationRequestId:requestId,isolateId:isolate,requestOrdinal:n,startupWarm:startupWarmStatus()}));
 const inner=new Request(API+u.pathname.slice(prefix.length)+u.search,request);
 const started=performance.now(),response=await worker.fetch(inner,env,ctx);
 const headers=new Headers(response.headers);
 headers.set('x-qual-request-id',requestId);headers.set('x-qual-isolate-id',isolate);headers.set('x-qual-ordinal',String(n));headers.set('x-qual-wall-ms',String(performance.now()-started));
 return new Response(response.body,{status:response.status,headers});
}};
