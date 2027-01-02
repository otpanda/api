import test from 'node:test';import assert from 'node:assert/strict';
import {createAuthOnlyWorker} from '../src/auth-only-worker.js';import {recoveryDeliveryStatus} from '../src/recovery-notifier.js';import {database} from './sqlite-helper.js';
const NOW=1800000000000,API='https://otpanda-api.abrahammurciano.workers.dev';
function fixture(){const raw=database();let probes=0,writes=0,fail=false;const db={prepare(sql){if(!/^\s*SELECT\b/i.test(sql))writes++;if(sql.includes('SELECT 1 x FROM recovery_')){probes++;if(fail)throw Error('private token owner details');}return raw.prepare(sql);}};return{raw,db,get probes(){return probes;},get writes(){return writes;},set fail(v){fail=v;}};}
function job(raw,id,{kind='recovery-request',delivered=null,failed=null,superseded=null,expires=NOW-1}={}){raw.sqlite.prepare("INSERT OR IGNORE INTO accounts(owner_id,created_at) VALUES('owner',1)").run();raw.sqlite.prepare('INSERT INTO recovery_code_jobs(job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at,delivered_at,failed_at,failure,superseded_at,code_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(id,kind==='decoy'?null:'owner',kind,'digest','encrypted',NOW-1000,expires,delivered,failed,failed?'attempts':null,superseded,'code-id');}
test('public recovery status matches terminal/expired semantics without expiry writes',async()=>{for(const c of [{name:'empty',want:'ok'},{name:'live',opts:{expires:NOW+1000},want:'ok'},{name:'expired',opts:{},want:'attention'},{name:'failed',opts:{failed:NOW-1,expires:NOW+1000},want:'attention'},{name:'delivered',opts:{delivered:NOW-5},want:'ok'},{name:'superseded',opts:{superseded:NOW-5},want:'ok'},{name:'decoy',opts:{kind:'decoy',delivered:NOW-5},want:'ok'}]){const f=fixture();try{if(c.opts)job(f.raw,'fixture',c.opts);const before=f.raw.sqlite.prepare('SELECT total_changes() n').get().n;assert.equal(await recoveryDeliveryStatus({db:f.db,clock:()=>NOW}),c.want,c.name);assert.equal(f.writes,0);assert.equal(f.raw.sqlite.prepare('SELECT total_changes() n').get().n,before);if(c.name==='expired')assert.equal(f.raw.sqlite.prepare('SELECT failed_at FROM recovery_code_jobs').get().failed_at,null);}finally{f.raw.sqlite.close();}}});
test('actual public readiness uses concurrent cache, TTL and failure attention without any writes',async()=>{const f=fixture();let now=NOW;const yes={limit:async()=>{throw Error('must not consume quota');}},env={DB:f.db,DEPLOYMENT_STAGE:'auth-only',AUTH_ONLY_SIGNUP_MODE:'public',BREVO_API_KEY:'fictional',BREVO_SENDER_EMAIL:'otpanda.app@gmail.com',BREVO_REPLY_TO_EMAIL:'otpanda.app@gmail.com',...Object.fromEntries(['SIGNUP_ADDRESS_LIMIT','SIGNUP_GLOBAL_LIMIT','SIGNUP_VERIFY_ADDRESS_LIMIT','SIGNUP_VERIFY_GLOBAL_LIMIT','IDENTITY_ADDRESS_LIMIT','IDENTITY_AUTH_GLOBAL_LIMIT','IDENTITY_READ_GLOBAL_LIMIT'].map(n=>[n,yes]))},worker=createAuthOnlyWorker({clock:()=>now}),read=async()=>{const r=await worker.fetch(new Request(API+'/ready'),env);assert.equal(r.status,200);const j=await r.json();assert.doesNotMatch(JSON.stringify(j),/private|token|owner|count|code-id/);return j.recoveryDelivery;};try{assert.deepEqual(await Promise.all([read(),read(),read(),read()]),['ok','ok','ok','ok']);assert.equal(f.probes,3);await read();assert.equal(f.probes,3);now+=60001;job(f.raw,'expired');assert.equal(await read(),'attention');assert.equal(f.probes,6);assert.equal(f.writes,0);now+=60001;f.fail=true;assert.equal(await read(),'attention');const failedProbes=f.probes;now+=9999;await read();assert.equal(f.probes,failedProbes);f.fail=false;now+=2;await read();assert.equal(f.probes,failedProbes+3);assert.equal(f.writes,0);}finally{f.raw.sqlite.close();}});

test('failed notification attention, delivered notification ok, no public writes',async()=>{
 for(const failed of [true,false]){
  const f=fixture();try{
   // Fixture FK prerequisites are unrelated to status selection; keep real table checks.
   f.raw.sqlite.exec('PRAGMA foreign_keys=OFF');
   f.raw.sqlite.prepare("INSERT INTO recovery_notifications(notification_id,owner_id,request_id,kind,created_at,delivered_at,failed_at) VALUES('notice','owner','request','requested',?,?,?)").run(NOW-1000,failed?null:NOW-1,failed?NOW-1:null);
   const before=f.raw.sqlite.prepare('SELECT total_changes() n').get().n;assert.equal(await recoveryDeliveryStatus({db:f.db,clock:()=>NOW}),failed?'attention':'ok');assert.equal(f.writes,0);assert.equal(f.raw.sqlite.prepare('SELECT total_changes() n').get().n,before);
  }finally{f.raw.sqlite.close();}
 }
});

test('every readiness question is answered by an index, not by a table scan',async()=>{
 // api#183: the probe is the only reader that asks this question, so the statement it actually sends is
 // explained here rather than a copy of it. A future edit to the probe that drops the index has to show up
 // in this test, not only in production.
 const f=fixture(),seen=[];
 const db={prepare(sql){if(/^\s*SELECT 1 x FROM recovery_/.test(sql))seen.push(sql);return f.raw.prepare(sql);}};
 try{
  assert.equal(await recoveryDeliveryStatus({db,clock:()=>NOW}),'ok');
  assert.equal(seen.length,3,'the probe asks three existence questions');
  const explain=sql=>f.raw.sqlite.prepare('EXPLAIN QUERY PLAN '+sql).all().map(r=>r.detail).join(' | ');
  assert.match(seen[0],/FROM recovery_notifications WHERE failed_at IS NOT NULL/);
  assert.match(explain(seen[0]),/USING COVERING INDEX recovery_notifications_failed/);
  // The two code-job questions are separate statements: SQLite will not use a partial index through the
  // OR that used to join them, and asked on their own each one is served by its own index.
  assert.match(seen[1],/FROM recovery_code_jobs WHERE kind<>'decoy' AND failed_at IS NOT NULL/);
  assert.match(explain(seen[1]),/USING INDEX recovery_code_jobs_failed/);
  assert.match(seen[2],/expires_at<=\?1/);
  assert.match(explain(seen[2]),/USING INDEX recovery_code_jobs_expiry/);
  for(const sql of seen)assert.doesNotMatch(explain(sql),/\bSCAN\b/,sql+' is answered by a scan');
 }finally{f.raw.sqlite.close();}
});
