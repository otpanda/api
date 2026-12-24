import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';

export function recordResponse(check, response, text) {
 const rawType=(response.headers.get('content-type')??'').split(';',1)[0].trim().toLowerCase();
 const type=rawType==='application/json'?'json':rawType==='text/plain'?'plain':rawType==='text/html'?'html':rawType?'other':'none';
 const signature=response.headers.get('x-qual-fixture');
 const ray=response.headers.get('cf-ray');
 const fingerprint=Object.freeze({check,status:response.status,type,
  body:!text.length?'empty':type==='html'?'html':type==='plain'?'plain':type==='json'?'json':'other',
  fixture:signature==='ready'||signature==='miss'?signature:null,
  ray:/^[0-9a-f]{16,32}(?:-[A-Z]{3})?$/.test(ray??'')?ray:null});
 console.log(JSON.stringify(fingerprint));
 return fingerprint;
}

async function probe(base, path, kind, status, signature) {
 try {
  const res=await fetch(base+path,{redirect:'manual',signal:AbortSignal.timeout(6000)});
  const text=await res.text();
  const evidence=recordResponse(kind,res,text);
  assert.equal(evidence.status,status);
  assert.equal(evidence.fixture,signature);
  if(signature==='ready')assert.equal(JSON.parse(text).ready,true);
  else assert.equal(evidence.body,'empty');
  return true;
 } catch {
  console.log(JSON.stringify({check:kind,passed:false}));
  return false;
 }
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const base=process.argv[2];
 const after=process.argv[3]==='after';
 const ready=await probe(base,'/ready',after?'ready-after-failure':'ready-before',200,'ready');
 const miss=after||await probe(base,'/known-probe-miss','known-miss',404,'miss');
 if(!ready||!miss)process.exitCode=1;
}
