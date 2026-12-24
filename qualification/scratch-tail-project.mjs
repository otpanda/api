import {createInterface} from 'node:readline';
const ray=x=>typeof x==='string'&&/^[0-9a-f]{16,32}(?:-[A-Z]{3})?$/.test(x)?x:null;
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x)?x:null;
const integer=x=>Number.isSafeInteger(x)&&x>=0?x:null;
const route=x=>['ready','batch','session','miss'].includes(x)?x:null;
let chunks=[], size=0;
for await (const line of createInterface({input:process.stdin,crlfDelay:Infinity})) {
 if(!line.trim())continue;
 chunks.push(line); size+=line.length;
 if(size>1024*1024)throw Error('Oversized tail event');
 if(line.trimEnd()!=='}' && !(chunks.length===1 && line.startsWith('{') && line.endsWith('}')))continue;
 let event;
 try {event=JSON.parse(chunks.join('\n'));} catch {throw Error('Invalid tail event');}
 chunks=[];size=0;
 const logs=[];
 for(const log of event.logs??[])for(const item of log.message??[]){
  try {
   const v=JSON.parse(item);
   if(route(v.ingress))logs.push({message:[JSON.stringify({ingress:route(v.ingress),ray:ray(v.ray)})]});
   if(uuid(v.qualificationRequestId)&&uuid(v.isolateId)&&integer(v.requestOrdinal))logs.push({message:[JSON.stringify({qualificationRequestId:uuid(v.qualificationRequestId),isolateId:uuid(v.isolateId),requestOrdinal:integer(v.requestOrdinal)})]});
  }catch { /* discard unrecognized content */ }
 }
 console.log(JSON.stringify({logs,exceptions:Array.isArray(event.exceptions)?event.exceptions.map(()=>null):null,
  cpuTime:event.cpuTime!==null&&Number.isFinite(event.cpuTime)?event.cpuTime:null,
  status:integer(event.event?.response?.status),ray:ray(event.event?.request?.headers?.['cf-ray']),
  eventTimestamp:integer(event.eventTimestamp),scriptVersion:uuid(event.scriptVersion?.id),
  outcome:event.outcome==='ok'?'ok':'other',truncated:typeof event.truncated==='boolean'?event.truncated:null}));
}
if(chunks.length)throw Error('Incomplete tail event');
