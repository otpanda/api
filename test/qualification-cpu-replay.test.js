import {test} from 'node:test';
import assert from 'node:assert/strict';
const source=import('../qualification/cpu-replay-witness.mjs');
function fixture(){
 const rows=Array.from({length:12},(_,i)=>({requestId:`secret-request-${i}`,isolateId:'secret-isolate',requestOrdinal:i+1,hidden:'private-driver-field'}));
 const events=rows.map(({requestId,isolateId,requestOrdinal})=>({outcome:'ok',truncated:false,exceptions:[],cpuTime:9,event:{url:'private-url'},logs:[{message:['private-log',JSON.stringify({qualificationRequestId:requestId,isolateId,requestOrdinal,body:'private-marker-field'})]}]}));
 return {rows,events};
}
const build=(buildWitness,{rows,events})=>buildWitness(events.map(x=>JSON.stringify(x)).join('\n'),JSON.stringify({results:rows.slice(0,10)}),JSON.stringify({results:rows.slice(10)}));
const markerAt=(f,i,x)=>{f.events[i].logs[0].message[1]=JSON.stringify({...JSON.parse(f.events[i].logs[0].message[1]),...x});};
test('original and minimized witness agree, with only aliases and stable counts',async()=>{
 const {buildWitness,replay}=await source;const f=fixture();f.events[0].cpuTime=44;f.events[3].cpuTime=30;f.events[5].cpuTime=10.5;
 const {witness,verdict}=build(buildWitness,f);assert.equal(verdict.pass,true);assert.deepEqual(verdict,replay(witness));
 assert.equal(witness.matchingMarkers,12);assert.deepEqual(witness.requests.map(x=>x.length),[10,2]);
 assert.match(JSON.stringify(witness),/"i0"/);assert.doesNotMatch(JSON.stringify(witness),/private|secret-request|secret-isolate|https:/);
 assert.deepEqual(verdict.output.firstUseOverruns.map(x=>x.cpuMs),[44]);assert.deepEqual(verdict.output.warmOverruns.map(x=>x.cpuMs),[30,10.5]);
});
for(const [name,change,reason] of [
 ['missing marker',f=>f.events.pop(),/Missing correlated/],
 ['duplicate ID',f=>f.rows[9].requestId=f.rows[8].requestId,/Duplicate request IDs/],
 ['duplicate marker in same event',f=>f.events[5].logs[0].message.push(f.events[5].logs[0].message[1]),/Duplicate tail event/],
 ['duplicate marker in new event',f=>f.events.push(f.events[5]),/Duplicate tail event/],
 ['isolate mismatch',f=>markerAt(f,3,{isolateId:'private-other-isolate'}),/Isolate correlation/],
 ['ordinal mismatch',f=>markerAt(f,3,{requestOrdinal:7}),/Ordinal correlation/],
 ['incomplete lifecycle',f=>f.rows[11].requestOrdinal=13,/Incomplete isolate lifecycle/],
 ['truncated',f=>f.events[0].truncated=true,/Truncated tail/],
 ['exception',f=>f.events[0].exceptions=[{message:'private exception'}],/Worker exception/],
 ['bad outcome',f=>f.events[0].outcome='private other outcome',/runtime failed/],
 ['negative CPU',f=>f.events[0].cpuTime=-1,/Invalid CPU/],
 ['non-finite CPU',f=>f.events[0].cpuTime=Infinity,/Invalid CPU/],
 ['over 3x',f=>f.events[4].cpuTime=30.01,/Warm CPU exceeds/],
 ['three warm overruns',f=>[4,5,6].forEach(i=>f.events[i].cpuTime=11),/Warm CPU exceeds/],
])test(`replay retains original rejection: ${name}`,async()=>{
 const {buildWitness,replay}=await source;const f=fixture();change(f);const {witness,verdict}=build(buildWitness,f);assert.equal(verdict.pass,false);assert.match(verdict.reason,reason);assert.deepEqual(replay(witness),verdict);assert.doesNotMatch(JSON.stringify(witness),/private|secret-request|secret-isolate/);
});
test('malformed capture, wrong driver counts, hidden fields and forged marker counts fail closed',async()=>{
 const {buildWitness,replay}=await source;const f=fixture();const {witness}=build(buildWitness,f);
 assert.throws(()=>buildWitness('{"unterminated":1','{}','{}'),/Incomplete tail/);
 assert.throws(()=>buildWitness('','{"results":[]}','{"results":[]}'),/Invalid or excessive/);
 assert.throws(()=>replay({...witness,private:'leak'}),/Invalid or excessive/);
 assert.throws(()=>replay({...witness,matchingMarkers:1}),/Invalid or excessive/);
 assert.throws(()=>replay({...witness,totalEvents:4097}),/Invalid or excessive/);
});
