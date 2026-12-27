import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { firstFailureRow, responseEvidence, tailHealth } from '../qualification/common-horizon-diagnostics.mjs';
import { checkCpu } from '../qualification/check-cpu.mjs';

const source=new URL('../qualification/',import.meta.url).pathname;
const fixture=JSON.parse(readFileSync(join(source,'fixture.json'),'utf8'));
const node=join(source,'driver.mjs'), dart=join(source,'client-http.dart'), summarizer=join(source,'common-horizon-diagnostics.mjs');
const dartBin=process.env.OTPANDA_DART_TEST_BIN;
const privateText='synthetic-private-body-or-header-never-export';
const ray='a6f13827dc6deb39-SEA';
const isolate='0ee971c6-828e-4c70-af7f-98e3abf90965';
const request=n=>({requestId:`02020202-0202-0202-0202-${String(n).padStart(12,'0')}`,isolateId:isolate,requestOrdinal:n});
const event=(r,extra={})=>({outcome:'ok',truncated:false,exceptions:[],cpuTime:2,logs:[{message:[JSON.stringify({qualificationRequestId:r.requestId,isolateId:r.isolateId,requestOrdinal:r.requestOrdinal})]}],...extra});
const stringify=events=>events.map(e=>JSON.stringify(e,null,2)).join('\n');

async function withFixture(respond,check,{fixtureText,copyCode=false}={}){
 const dir=mkdtempSync(join(tmpdir(),'otpanda-horizon-diagnostic-'));
 const qualification=join(dir,'qualification'); mkdirSync(qualification); copyFileSync(join(source,'fixture.json'),join(qualification,'fixture.json'));
 if(fixtureText!==undefined)writeFileSync(join(qualification,'fixture.json'),fixtureText);
 // A run that must fail before any request needs the driver beside its own fixture, since the driver reads
 // fixture.json relative to its module. The copied files are the real ones from the source tree.
 if(copyCode)for(const name of ['driver.mjs','common-horizon-diagnostics.mjs','check-cpu.mjs'])copyFileSync(join(source,name),join(qualification,name));
 const methods=[];
 const server=createServer((req,res)=>{
  methods.push({method:req.method,path:new URL(req.url,'http://localhost').pathname,authorized:req.headers.authorization===`Bearer ${fixture.access}`});
  respond(req,res,methods.length);
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const base=`http://127.0.0.1:${server.address().port}/fixture`;
 const run=(prog,file)=>new Promise((resolve,reject)=>{
  const child=spawn(prog,[file,base],{cwd:dir}); let stdout='',stderr='';
  child.stdout.on('data',b=>stdout+=b); child.stderr.on('data',b=>stderr+=b);
  child.once('error',reject); child.once('close',code=>resolve({code,stdout,stderr}));
 });
 const summarize=()=>new Promise(resolve=>{
  const child=spawn(process.execPath,[summarizer],{cwd:dir}); let out='',err='';
  child.stdout.on('data',b=>out+=b); child.stderr.on('data',b=>err+=b);
  child.once('close',code=>resolve({code,out,err}));
 });
 const failureRow=()=>JSON.parse(readFileSync(join(qualification,'common-horizon-first-failure.json'),'utf8'));
 try { await check({run,methods,qualification,summarize,failureRow,driver:copyCode?join(qualification,'driver.mjs'):node}); }
 finally { await new Promise(resolve=>server.close(resolve)); rmSync(dir,{recursive:true,force:true}); }
}

function assertPrivate(text){
 for(const value of [privateText,fixture.access,'/fixture','http://127.0.0.1'])assert.ok(!text.includes(value),`leaked ${value}`);
}
const row=(stage,ordinal,responseClass,providerRequestId)=>({stage,ordinal,responseClass,providerRequestId});

test('response evidence admits only a bounded class and a shaped Cloudflare Ray',()=>{
 const headers=(type,id)=>new Headers({'content-type':type,'cf-ray':id});
 assert.deepEqual(responseEvidence({status:404,headers:headers('Text/HTML; charset=UTF-8',ray)}),{responseClass:'http-404/html',providerRequestId:ray});
 assert.deepEqual(responseEvidence({status:404,headers:headers(`x-${privateText}`,`${ray}, ${ray}`)}),{responseClass:'http-404/other',providerRequestId:null});
 assert.deepEqual(responseEvidence({status:404,headers:headers('text/html',privateText)},{empty:true}),{responseClass:'http-404/empty',providerRequestId:null});
 assert.deepEqual(responseEvidence(undefined,{failure:'transport'}),{responseClass:'no-response',providerRequestId:null});
 assert.deepEqual(responseEvidence(undefined,{failure:'no-attempt'}),{responseClass:'no-attempt',providerRequestId:null});
 assert.deepEqual(responseEvidence({status:200,headers:headers('application/json','')},{reason:'missing-envelope'}),{responseClass:'malformed-200/json/missing-envelope',providerRequestId:null});
 assert.deepEqual(responseEvidence({status:200,headers:headers('text/html','')},{reason:'invalid-json'}),{responseClass:'malformed-200/html/invalid-json',providerRequestId:null});
 assert.deepEqual(responseEvidence({status:200,headers:headers('application/json','')},{reason:privateText}),{responseClass:'malformed-200/json/invalid-json',providerRequestId:null});
 assert.deepEqual(responseEvidence({status:200,headers:headers('application/json','')},{failure:'body-read'}),{responseClass:'body-read/json',providerRequestId:null});
});

test('first-failure validation refuses non-string values before any pattern test',()=>{
 const fake=type=>({get:name=>name==='cf-ray'?[ray]:type});
 assert.deepEqual(firstFailureRow('node-batch',1,{responseClass:['http-404/html'],providerRequestId:[ray]}),row('node-batch',1,'unknown-response',null));
 assert.deepEqual(firstFailureRow('node-batch',1,{responseClass:{toString:()=>'http-404/html'},providerRequestId:{value:ray}}),row('node-batch',1,'unknown-response',null));
 assert.deepEqual(firstFailureRow('node-batch',1,{responseClass:'http-404/html',providerRequestId:ray}),row('node-batch',1,'http-404/html',ray));
 assert.deepEqual(responseEvidence({status:404,headers:fake('text/html')}),{responseClass:'http-404/html',providerRequestId:null});
 assert.deepEqual(responseEvidence({status:404,headers:fake(`x-${privateText}`)}),{responseClass:'http-404/other',providerRequestId:null});
 assert.deepEqual(responseEvidence({status:404,headers:{get:name=>name==='cf-ray'?[ray]:['text/html']}}),{responseClass:'http-404/other',providerRequestId:null});
});

test('end to end: a first 404 keeps one allowlisted row in the artifact and the run stays nonzero',async()=>{
 await withFixture((req,res)=>{res.writeHead(404,{'content-type':'text/html','cf-ray':ray});res.end(privateText);},async ({run,methods,qualification,summarize,failureRow})=>{
  const r=await run(process.execPath,node);
  assert.notEqual(r.code,0); assert.match(r.stderr,/http-404\/html/); assert.ok(r.stderr.includes(ray)); assertPrivate(r.stderr); assertPrivate(r.stdout);
  // The read-only GET is retried three times before the run fails, so the fixture sees four attempts
  // on the same route and the evidence still records one failure at the first step.
  assert.deepEqual(methods,[{method:'GET',path:'/fixture/v1/manage/totp-codes',authorized:true},{method:'GET',path:'/fixture/v1/manage/totp-codes',authorized:true},{method:'GET',path:'/fixture/v1/manage/totp-codes',authorized:true},{method:'GET',path:'/fixture/v1/manage/totp-codes',authorized:true}]);
  assert.ok(!existsSync(join(qualification,'batch-result.json')));
  assert.ok(!existsSync(join(qualification,'common-horizon-observed.jsonl')));
  assert.deepEqual(failureRow(),row('node-batch',1,'http-404/html',ray));
  writeFileSync(join(qualification,'tail.jsonl'),'');
  writeFileSync(join(qualification,'tail-errors.txt'),'');
  const s=await summarize();
  assert.equal(s.code,0,s.err); assertPrivate(s.out); assertPrivate(s.err);
  assert.deepEqual(JSON.parse(s.out),{tailHealth:'empty',correlatedResponses:0,tailPositive:false,tailStderr:'empty',firstFailure:row('node-batch',1,'http-404/html',ray)});
  assert.deepEqual(JSON.parse(readFileSync(join(qualification,'common-horizon-diagnostics-result.json'),'utf8')),JSON.parse(s.out));
 });
});

test('end to end: no response at all is classified and never positive',async()=>{
 await withFixture((req,res)=>{res.destroy();},async ({run,methods,qualification,summarize,failureRow})=>{
  const r=await run(process.execPath,node);
  assert.notEqual(r.code,0); assert.match(r.stderr,/no-response/); assertPrivate(r.stderr);
  assert.equal(methods.length,1);
  assert.deepEqual(failureRow(),row('node-batch',1,'no-response',null));
  writeFileSync(join(qualification,'tail.jsonl'),'');
  const s=await summarize();
  const artifact=JSON.parse(s.out);
  assert.equal(artifact.tailHealth,'empty'); assert.equal(artifact.tailPositive,false);
  assert.deepEqual(artifact.firstFailure,row('node-batch',1,'no-response',null));
 });
});

test('end to end: a 200 JSON envelope without a body is a malformed response, not a raw exception',async()=>{
 await withFixture((req,res)=>{res.writeHead(200,{'content-type':'application/json','cf-ray':ray});res.end(JSON.stringify({requestId:privateText,isolateId:privateText,requestOrdinal:1,status:200,queryCount:1,wallMs:1}));},async ({run,methods,qualification,summarize,failureRow})=>{
  const r=await run(process.execPath,node);
  assert.notEqual(r.code,0); assert.match(r.stderr,/malformed-200\/json\/missing-envelope/); assertPrivate(r.stderr); assertPrivate(r.stdout);
  assert.equal(methods.length,1);
  assert.deepEqual(failureRow(),row('node-batch',1,'malformed-200/json/missing-envelope',ray));
  writeFileSync(join(qualification,'tail.jsonl'),'');
  const artifact=JSON.parse((await summarize()).out);
  assert.deepEqual(artifact.firstFailure,row('node-batch',1,'malformed-200/json/missing-envelope',ray));
  assert.equal(artifact.tailPositive,false);
 });
});

test('end to end: an empty 200 body and a 302 redirect are classified without a second request',async()=>{
 await withFixture((req,res)=>{res.writeHead(200,{'content-type':'application/json'});res.end('');},async ({run,methods,qualification,failureRow})=>{
  const r=await run(process.execPath,node);
  assert.notEqual(r.code,0); assert.equal(methods.length,1);
  assert.deepEqual(failureRow(),row('node-batch',1,'malformed-200/empty/empty-body',null));
 });
 await withFixture((req,res)=>{res.writeHead(302,{'content-type':'text/html',location:'/fixture/v1/manage/totp-codes?followed=1'});res.end(privateText);},async ({run,methods,qualification,summarize,failureRow})=>{
  const r=await run(process.execPath,node);
  assert.notEqual(r.code,0); assert.match(r.stderr,/http-302\/html/); assertPrivate(r.stderr);
  assert.deepEqual(methods,[{method:'GET',path:'/fixture/v1/manage/totp-codes',authorized:true}]);
  assert.deepEqual(failureRow(),row('node-batch',1,'http-302/html',null));
  writeFileSync(join(qualification,'tail.jsonl'),'');
  const artifact=JSON.parse((await summarize()).out);
  assert.equal(artifact.tailHealth,'empty'); assert.equal(artifact.tailPositive,false);
  assert.deepEqual(artifact.firstFailure,row('node-batch',1,'http-302/html',null));
 });
});

test('end to end: a run that never reaches a request is recorded as no attempt',async()=>{
 await withFixture((req,res)=>{res.writeHead(500,{'content-type':'text/plain'});res.end(privateText);},async ({run,methods,qualification,summarize,failureRow,driver})=>{
  const r=await run(process.execPath,driver);
  assert.notEqual(r.code,0); assert.equal(methods.length,0); assertPrivate(r.stderr);
  assert.deepEqual(failureRow(),row('node-batch',1,'no-attempt',null));
  const artifact=JSON.parse((await summarize()).out);
  assert.equal(artifact.tailHealth,'unavailable'); assert.equal(artifact.tailPositive,false);
  assert.deepEqual(artifact.firstFailure,row('node-batch',1,'no-attempt',null));
 },{fixtureText:'{}',copyCode:true});
});

test('end to end: a 200 array body and a top-level array are malformed in the Node client',async()=>{
 await withFixture((req,res)=>{res.writeHead(200,{'content-type':'application/json','cf-ray':ray});res.end(JSON.stringify({...request(1),status:200,body:[]}));},async ({run,methods,qualification,failureRow})=>{
  const r=await run(process.execPath,node);
  assert.notEqual(r.code,0); assert.match(r.stderr,/malformed-200\/json\/missing-envelope/); assertPrivate(r.stderr); assertPrivate(r.stdout);
  assert.equal(methods.length,1); assert.ok(!existsSync(join(qualification,'batch-result.json')));
  assert.deepEqual(failureRow(),row('node-batch',1,'malformed-200/json/missing-envelope',ray));
 });
 await withFixture((req,res)=>{res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify([{...request(1),status:200,body:{totalCodes:0}}]));},async ({run,methods,qualification,failureRow})=>{
  const r=await run(process.execPath,node);
  assert.notEqual(r.code,0); assert.match(r.stderr,/malformed-200\/json\/invalid-json/); assertPrivate(r.stderr);
  assert.equal(methods.length,1); assert.ok(!existsSync(join(qualification,'batch-result.json')));
  assert.deepEqual(failureRow(),row('node-batch',1,'malformed-200/json/invalid-json',null));
 });
});

test('Node partial success does not print response-controlled data before the next failure',async()=>{
 await withFixture((req,res,n)=>{
  if(n===1){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({requestId:privateText,isolateId:privateText,status:privateText,queryCount:privateText,wallMs:privateText,body:{totalCodes:privateText}}));return;}
  res.writeHead(404,{'content-type':'text/html','cf-ray':ray});res.end(privateText);
 },async ({run,methods,qualification,failureRow})=>{
  const r=await run(process.execPath,node);assert.notEqual(r.code,0);assertPrivate(r.stderr);assertPrivate(r.stdout);
  // One measured success, then the retried read-only GET: three more attempts before the run fails.
  assert.equal(methods.length,5);assert.ok(!existsSync(join(qualification,'batch-result.json')));
  assert.deepEqual(failureRow(),row('node-batch',2,'http-404/html',ray));
 });
});

test('real Node driver preserves all ten ordered checks; a matching Tail row is positive evidence only',async()=>{
 const events=[];
 await withFixture((req,res,n)=>{const value=request(n);events.push(event(value));res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({...value,status:200,queryCount:1,wallMs:3,body:{totalCodes:0}}));},async ({run,methods,qualification,summarize})=>{
  const r=await run(process.execPath,node); assert.equal(r.code,0,r.stderr);
  assert.equal(methods.length,10); assert.ok(methods.every(m=>m.method==='GET'&&m.authorized));
  assert.equal(methods[3].path,'/fixture/v1/manage/session');
  assert.ok(!existsSync(join(qualification,'common-horizon-first-failure.json')));
  const observed=readFileSync(join(qualification,'common-horizon-observed.jsonl'),'utf8').trim().split('\n').map(l=>JSON.parse(l));
  assert.deepEqual(observed,Array.from({length:10},(_,i)=>request(i+1)));
  assert.equal(JSON.parse(readFileSync(join(qualification,'batch-result.json'),'utf8')).results.length,10);
  assert.deepEqual(tailHealth(observed,stringify(events.slice(0,1))),{tailHealth:'correlated',correlatedResponses:1});
  assert.throws(()=>checkCpu(events,observed),/Missing qualification requests/);
  writeFileSync(join(qualification,'tail.jsonl'),stringify(events));
  const artifact=JSON.parse((await summarize()).out);
  assert.equal(artifact.tailHealth,'correlated'); assert.equal(artifact.tailPositive,true);
  // Null means no client wrote a row, not that no attempt happened; the run itself proves the requests occurred.
  assert.equal(artifact.firstFailure,null);
 });
});

test('Tail absence, unrelated rows, corrupt records, duplicate identity and failed invocation are never positive',()=>{
 const r=request(1), valid=event(r);
 for(const [observed,raw,expected] of [
  [[r],'',{tailHealth:'empty',correlatedResponses:0}],
  [[r],stringify([event(request(2))]),{tailHealth:'unverified',correlatedResponses:0}],
  [[r],stringify([valid])+'{',{tailHealth:'invalid',correlatedResponses:0}],
  [[r],stringify([valid,valid]),{tailHealth:'unverified',correlatedResponses:0}],
  [[r,r],stringify([valid]),{tailHealth:'unverified',correlatedResponses:0}],
  [[r],stringify([event({...r,requestOrdinal:2})]),{tailHealth:'unverified',correlatedResponses:0}],
  [[r],stringify([event(r,{outcome:'exception'})]),{tailHealth:'unverified',correlatedResponses:0}],
  [[],stringify([valid]),{tailHealth:'unverified',correlatedResponses:0}],
 ]) assert.deepEqual(tailHealth(observed,raw),expected);
 const full=Array.from({length:12},(_,i)=>request(i+1));
 assert.throws(()=>checkCpu([],full),/Missing correlated CPU evidence/);
 assert.equal(checkCpu(full.map(r=>event(r)),full).requests,12);
});

test('the artifact admits only the allowlisted first-failure shape, whatever the file says',async()=>{
 const cases=[
  ['{"stage":"node-batch","ordinal":1,"responseClass":"http-404/html","providerRequestId":"'+ray+'","note":"'+privateText+'"}',row('unknown',0,'invalid-record',null)],
  ['{"stage":"node-batch","ordinal":1,"responseClass":"'+privateText+'","providerRequestId":null}',row('unknown',0,'invalid-record',null)],
  ['{"stage":"node-batch","ordinal":1,"responseClass":"http-404/html","providerRequestId":"'+privateText+'"}',row('unknown',0,'invalid-record',null)],
  ['{"stage":"node-batch","ordinal":99,"responseClass":"http-404/html","providerRequestId":null}',row('unknown',0,'invalid-record',null)],
  ['not json '+privateText,row('unknown',0,'invalid-record',null)],
  ['{"stage":"node-batch","ordinal":1,"responseClass":["http-404/html"],"providerRequestId":null}',row('unknown',0,'invalid-record',null)],
  ['{"stage":["node-batch"],"ordinal":1,"responseClass":"http-404/html","providerRequestId":null}',row('unknown',0,'invalid-record',null)],
  ['{"stage":{"value":"node-batch"},"ordinal":1,"responseClass":"http-404/html","providerRequestId":null}',row('unknown',0,'invalid-record',null)],
  ['{"stage":"node-batch","ordinal":1,"responseClass":"http-404/html","providerRequestId":["'+ray+'"]}',row('unknown',0,'invalid-record',null)],
 ];
 for(const [text,expected] of cases){
  await withFixture(()=>{},async ({qualification,summarize})=>{
   writeFileSync(join(qualification,'common-horizon-first-failure.json'),text);
   const s=await summarize(); assertPrivate(s.out); assertPrivate(s.err);
   assert.deepEqual(JSON.parse(s.out).firstFailure,expected);
  });
 }
});

test('diagnostic CLI projects only categorical output, excluding unrelated raw Tail and stderr',async()=>{
 await withFixture(()=>assert.fail('the summarizer must not call the network'),async ({qualification,summarize})=>{
  const r=request(1);
  writeFileSync(join(qualification,'common-horizon-observed.jsonl'),JSON.stringify(r)+'\n');
  writeFileSync(join(qualification,'tail.jsonl'),stringify([event(r,{syntheticRawHeader:privateText})]));
  writeFileSync(join(qualification,'tail-errors.txt'),privateText);
  const result=await summarize();
  assert.equal(result.code,0,result.err); assertPrivate(result.out); assertPrivate(result.err);
  const expected={tailHealth:'correlated',correlatedResponses:1,tailPositive:true,tailStderr:'nonempty',firstFailure:null};
  assert.deepEqual(JSON.parse(result.out),expected);
  assert.deepEqual(JSON.parse(readFileSync(join(qualification,'common-horizon-diagnostics-result.json'),'utf8')),expected);
 });
});

test('real Dart client classifies a first failure once and records it for the artifact',{skip:!dartBin},async()=>{
 await withFixture((req,res)=>{res.writeHead(404,{'content-type':'text/html','cf-ray':ray});res.end(privateText);},async ({run,methods,qualification,summarize,failureRow})=>{
  const r=await run(dartBin,dart); assert.notEqual(r.code,0);assert.match(r.stderr,/http-404\/html/);assert.ok(r.stderr.includes(ray));assertPrivate(r.stderr);
  // The read-only GET is retried three times before the run fails, so the fixture sees four attempts.
  assert.equal(methods.length,4);assert.ok(methods.every(m=>m.method==='GET'&&m.authorized));assert.ok(!existsSync(join(qualification,'dart-result.json')));
  assert.deepEqual(failureRow(),row('dart-batch',1,'http-404/html',ray));
  writeFileSync(join(qualification,'tail.jsonl'),'');
  const artifact=JSON.parse((await summarize()).out);
  assert.equal(artifact.tailHealth,'empty'); assert.equal(artifact.tailPositive,false);
  assert.deepEqual(artifact.firstFailure,row('dart-batch',1,'http-404/html',ray));
 });
});

test('real Dart client does not follow a redirect and classifies it as one request',{skip:!dartBin},async()=>{
 await withFixture((req,res)=>{res.writeHead(302,{'content-type':'text/html',location:'/fixture/v1/manage/totp-codes?followed=1'});res.end(privateText);},async ({run,methods,qualification,failureRow})=>{
  const r=await run(dartBin,dart); assert.notEqual(r.code,0);assert.match(r.stderr,/http-302\/html/);assertPrivate(r.stderr);
  assert.deepEqual(methods,[{method:'GET',path:'/fixture/v1/manage/totp-codes',authorized:true}]);
  assert.deepEqual(failureRow(),row('dart-batch',1,'http-302/html',null));
 });
});

test('real Dart client classifies a 200 envelope without a body as malformed',{skip:!dartBin},async()=>{
 await withFixture((req,res)=>{res.writeHead(200,{'content-type':'application/json','cf-ray':ray});res.end(JSON.stringify({...request(1),status:200}));},async ({run,methods,qualification,failureRow})=>{
  const r=await run(dartBin,dart); assert.notEqual(r.code,0);assert.match(r.stderr,/malformed-200\/json\/missing-envelope/);assertPrivate(r.stderr);
  assert.equal(methods.length,1);
  assert.deepEqual(failureRow(),row('dart-batch',1,'malformed-200/json/missing-envelope',ray));
 });
});

test('real Dart client rejects an array body envelope exactly once',{skip:!dartBin},async()=>{
 await withFixture((req,res)=>{res.writeHead(200,{'content-type':'application/json','cf-ray':ray});res.end(JSON.stringify({...request(1),status:200,body:[]}));},async ({run,methods,qualification,failureRow})=>{
  const r=await run(dartBin,dart); assert.notEqual(r.code,0);assert.match(r.stderr,/malformed-200\/json\/missing-envelope/);assertPrivate(r.stderr);
  assert.equal(methods.length,1);assert.ok(!existsSync(join(qualification,'dart-result.json')));
  assert.deepEqual(failureRow(),row('dart-batch',1,'malformed-200/json/missing-envelope',ray));
 });
});

test('real Dart client still accepts two valid synthetic envelopes',{skip:!dartBin},async()=>{
 const ids=fixture.ids.slice(0,3),period=30,start=30*10000000;
 const body={serverNow:start*1000+5000,coverageUntil:(start+period)*1000,totalCodes:ids.length,entries:ids.map(entryId=>({entryId,period,digits:6,validFrom:start,codes:['111111']})),omitted:[]};
 await withFixture((req,res,n)=>{res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({...request(n),body}));},async ({run,methods,qualification})=>{
  const r=await run(dartBin,dart); assert.equal(r.code,0,r.stderr);assert.equal(methods.length,2);assert.ok(methods.every(m=>m.authorized));
  assert.ok(!existsSync(join(qualification,'common-horizon-first-failure.json')));
  assert.equal(JSON.parse(readFileSync(join(qualification,'dart-result.json'),'utf8')).results.length,2);
 });
});
