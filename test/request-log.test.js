import test from 'node:test';
import assert from 'node:assert/strict';
import {logRequest,clientKind,authOutcome} from '../src/request-log.js';
import {createAuthOnlyWorker} from '../src/auth-only-worker.js';
import {database} from './sqlite-helper.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
const SECRETS=['otpda_SECRETTOKEN0123456789abcdefghijklmnopqrstuvwxyz','123456','owner@example.test','198.51.100.7','device-abc-123','Mozilla/5.0 SecretAgent'];
const req=(path,{method='POST',headers={},body}={})=>new Request(API+path,{method,headers:{'user-agent':SECRETS[5],'cf-connecting-ip':SECRETS[3],...headers},body});
async function run(request,response,extra){const lines=[];const out=await logRequest(request,async()=>response,{log:l=>lines.push(l),...extra});return {lines,out};}
test('one line per request carries route method status client auth reason and duration',async()=>{
 let t=0;const {lines,out}=await run(req('/v1/manage/sharing/invite',{headers:{origin:APP,authorization:'Bearer '+SECRETS[0]},body:JSON.stringify({email:SECRETS[2],code:SECRETS[1],deviceId:SECRETS[4]})}),Response.json({error:'forbidden'},{status:403}),{now:()=>(t+=7)});
 assert.equal(out.status,403);assert.deepEqual(await out.json(),{error:'forbidden'});
 assert.equal(lines.length,1);assert.deepEqual(JSON.parse(lines[0]),{req:'/v1/manage/sharing/invite',method:'POST',status:403,client:'web',auth:'forbidden',reason:'forbidden',ms:7});
 for(const s of SECRETS)assert.ok(!lines[0].includes(s),s);
});
test('auth outcomes are fixed labels',()=>{
 assert.equal(authOutcome({kind:'web',status:401,hasBearer:false}),'no_token');
 assert.equal(authOutcome({kind:'no_origin',status:401,hasBearer:true}),'bad_token_or_kind_mismatch');
 assert.equal(authOutcome({kind:'other_origin',status:403,hasBearer:false}),'origin_refused');
 assert.equal(authOutcome({kind:'web',status:200,hasBearer:false}),'none');
 assert.equal(clientKind(new Headers({origin:'chrome-extension://abcdef'})),'extension');
 assert.equal(clientKind(new Headers()),'no_origin');assert.equal(clientKind(new Headers({origin:'https://evil.example/'+SECRETS[0]})),'other_origin');
});
test('reason is only a short safe code; hostile bodies and routes are never copied',async()=>{
 let r=await run(req('/v1/manage/sharing/x'),Response.json({error:'invalid_request',code:'sharing:Bad',detail:SECRETS[2]},{status:400}));
 assert.equal(JSON.parse(r.lines[0]).reason,'invalid_request/sharing:Bad');
 r=await run(req('/v1/manage/sharing/x'),Response.json({error:'has spaces '+SECRETS[2]},{status:400}));assert.equal(JSON.parse(r.lines[0]).reason,'unspecified');
 r=await run(req('/v1/manage/sharing/x'),new Response('<html>'+SECRETS[2]+'</html>',{status:502,headers:{'content-type':'text/html'}}));assert.equal(JSON.parse(r.lines[0]).reason,'non_json_502');
 r=await run(req('/auth/'+SECRETS[0]),Response.json({error:'not_found'},{status:404}));assert.equal(JSON.parse(r.lines[0]).req,'unmatched');
 r=await run(req('/v1/manage/'+SECRETS[0].toUpperCase()),Response.json({},{status:200}));assert.equal(JSON.parse(r.lines[0]).req,'unmatched');
 for(const l of r.lines)for(const s of SECRETS)assert.ok(!l.includes(s));
});
test('thrown handler is logged as 500 and rethrown; a failing logger never changes the response; health is skipped',async()=>{
 const lines=[];await assert.rejects(logRequest(req('/v1/manage/sharing/x'),async()=>{throw new TypeError(SECRETS[2]);},{log:l=>lines.push(l)}),TypeError);
 const e=JSON.parse(lines[0]);assert.equal(e.status,500);assert.equal(e.reason,'unhandled:TypeError');assert.ok(!lines[0].includes(SECRETS[2]));
 const res=Response.json({ok:1});assert.equal(await logRequest(req('/v1/manage/sharing/x'),async()=>res,{log:()=>{throw Error('x');}}),res);
 assert.equal((await run(req('/health',{method:'GET'}),Response.json({}))).lines.length,0);
});
test('the deployed worker emits exactly one safe line per request',async()=>{
 const db=database(),worker=createAuthOnlyWorker(),lines=[];const orig=console.log;console.log=l=>lines.push(l);
 const yes={limit:async()=>({success:true})};
 try{
  const env={DEPLOYMENT_STAGE:'auth-only',DB:db};
  const r1=await worker.fetch(req('/v1/manage/session',{method:'GET',headers:{origin:APP}}),env,{waitUntil(){}});
  const r2=await worker.fetch(req('/v1/manage/session',{method:'GET',headers:{origin:'https://wrong.test',authorization:'Bearer '+SECRETS[0]}}),env,{waitUntil(){}});
  await worker.fetch(req('/nope/'+SECRETS[0],{method:'GET'}),env);
  assert.equal(lines.length,3,lines.join('\n'));
  const [a,b,c]=lines.map(l=>JSON.parse(l));
  assert.equal(a.req,'/v1/manage/session');assert.equal(a.client,'web');assert.equal(a.status,r1.status);
  assert.equal(b.client,'other_origin');assert.equal(b.status,r2.status);assert.equal(c.req,'unmatched');
  for(const l of lines)for(const s of SECRETS)assert.ok(!l.includes(s),s);
 }finally{console.log=orig;db.sqlite.close();}
});
