import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createAuthOnlyWorker} from '../src/auth-only-worker.js';
import {SEED_SYNC_NOTICE_BATCH,SEED_SYNC_NOTICE_CRON} from '../src/seed-sync-notices.js';
import {database} from './sqlite-helper.js';

const MIGRATION='0096_seed_sync_notice_delivery.sql',NOW=1800000000000;
const envFor=DB=>({DEPLOYMENT_STAGE:'auth-only',DB,BREVO_API_KEY:'synthetic',BREVO_SENDER_EMAIL:'project@example.test',BREVO_REPLY_TO_EMAIL:'project@example.test'});
const enrollFixture=(sq)=>{
 sq.exec("INSERT INTO accounts(owner_id,created_at) VALUES('owner',0),('other',0); INSERT INTO account_emails(owner_id,email,verified_at,updated_at) VALUES('owner','notice@example.test',0,0),('other','other@example.test',0,0)");
};
const add=(sq,id,at=NOW)=>sq.prepare("INSERT INTO seed_sync_notices(notice_id,owner_id,key_id,kind,created_at,delivery_ready) VALUES (?,'owner','fixture-key','enrolled',?,1)").run(id,at);
const run=(worker,env,ctx)=>worker.scheduled({cron:SEED_SYNC_NOTICE_CRON},env,ctx);

test('the configured cron drains only current-writer notices, caps work and uses waitUntil',async()=>{
 const db=database(':memory:',{skip:[MIGRATION]}),sq=db.sqlite;
 try{
  enrollFixture(sq);
  sq.prepare("INSERT INTO seed_sync_notices(notice_id,owner_id,key_id,kind,created_at) VALUES ('legacy','other','legacy-key','enrolled',?)").run(NOW-24*60*60*1000);
  db.migrate(MIGRATION);
  for(let i=0;i<SEED_SYNC_NOTICE_BATCH+1;i++)add(sq,'current-'+i);
  let queries=0;const sent=[],trace={prepare(q){queries++;return db.prepare(q);}};
  const worker=createAuthOnlyWorker({clock:()=>NOW,fetchImpl:async(url,init)=>{
   assert.equal(url,'https://api.brevo.com/v3/smtp/email');sent.push(JSON.parse(init.body));
   return Response.json({messageId:'fixture-accepted'},{status:201});
  }});
  const env=envFor(trace);let work;
  const workerConfig=JSON.parse(readFileSync(new URL('../wrangler.jsonc',import.meta.url),'utf8'));
  assert.equal(workerConfig.main,'src/auth-only-worker.js');
  assert.equal(workerConfig.triggers.crons.filter(c=>c===SEED_SYNC_NOTICE_CRON).length,1);
  await run(worker,{...env,DEPLOYMENT_STAGE:'other'},{waitUntil(){assert.fail('wrong stage scheduled work');}});
  assert.equal(queries,0);
  await run(worker,env,{waitUntil(p){work=p;}});assert.ok(work);await work;
  assert.equal(sent.length,SEED_SYNC_NOTICE_BATCH);
  assert.equal(queries,3*SEED_SYNC_NOTICE_BATCH+4);
  await run(worker,env);
  await run(worker,env);
  assert.equal(sent.length,SEED_SYNC_NOTICE_BATCH+1);
  assert.ok(sent.every(m=>m.to.length===1&&m.to[0].email==='notice@example.test'));
  assert.deepEqual({...sq.prepare("SELECT delivery_ready,attempts,delivered_at FROM seed_sync_notices WHERE notice_id='legacy'").get()},{delivery_ready:0,attempts:0,delivered_at:null});
 }finally{sq.close();}
});

test('uncertain delivery is not marked sent; next eligible run retries and terminal health is redacted',async(t)=>{
 const db=database(),sq=db.sqlite;const warn=t.mock.method(console,'warn',()=>{});
 try{
  enrollFixture(sq);add(sq,'private-notice-1');let now=NOW,attempts=0;
  const worker=createAuthOnlyWorker({clock:()=>now,fetchImpl:async()=>{
   attempts++;return Response.json({message:'provider-private'},{status:503});
  }});
  const env=envFor(db);
  await run(worker,env);await run(worker,env);
  assert.equal(attempts,1);
  assert.deepEqual({...sq.prepare('SELECT attempts,delivered_at,failed_at,next_attempt_at FROM seed_sync_notices').get()},{attempts:1,delivered_at:null,failed_at:null,next_attempt_at:NOW+120000});
  for(let i=1;i<5;i++){now+=60_000*2**i;await run(worker,env);}
  assert.equal(attempts,5);
  assert.deepEqual({...sq.prepare('SELECT attempts,delivered_at,failed_at FROM seed_sync_notices').get()},{attempts:5,delivered_at:null,failed_at:now});
  const warnings=warn.mock.calls.map(c=>c.arguments);
  assert.ok(warnings.some(([kind,json])=>kind==='seed-sync-notice-attention'&&JSON.parse(json).failed===1));
  assert.doesNotMatch(JSON.stringify(warnings),/notice@example|private-notice|fixture-key|provider-private/);
 }finally{sq.close();}
});

for(const outcome of ['failure','success'])test(`a stale ${outcome} cannot settle the newer worker's terminal attempt`,async()=>{
 const db=database(),sq=db.sqlite;
 try{
  enrollFixture(sq);add(sq,'overlapping');
  sq.prepare("UPDATE seed_sync_notices SET attempts=3 WHERE notice_id='overlapping'").run();
  const state=()=>({...sq.prepare("SELECT attempts,claimed_until,delivered_at,failed_at FROM seed_sync_notices WHERE notice_id='overlapping'").get()});
  const submit=()=>{let entered,finish;return {
   started:new Promise(r=>{entered=r;}),
   fetchImpl:()=>{entered();return new Promise(r=>{finish=r;});},
   settle:status=>finish(Response.json(status===201?{messageId:'synthetic-accepted'}:{error:'synthetic-rejected'},{status})),
  };};
  const stale=submit(),current=submit();let now=NOW;
  const make=x=>createAuthOnlyWorker({clock:()=>now,fetchImpl:x.fetchImpl});
  const env=envFor(db),first=run(make(stale),env);await stale.started;
  assert.deepEqual(state(),{attempts:4,claimed_until:NOW+60_000,delivered_at:null,failed_at:null});
  now+=61_000;
  const second=run(make(current),env);await current.started;
  const currentClaim={attempts:5,claimed_until:now+60_000,delivered_at:null,failed_at:null};
  assert.deepEqual(state(),currentClaim);
  stale.settle(outcome==='success'?201:503);await first;
  assert.deepEqual(state(),currentClaim,'obsolete worker must not clear or settle the newer lease');
  current.settle(201);await second;
  assert.deepEqual(state(),{...currentClaim,claimed_until:0,delivered_at:now});
 }finally{sq.close();}
});

test('the second row receives its own full lease after a delayed first submission',async()=>{
 const db=database(),sq=db.sqlite;
 try{
  enrollFixture(sq);add(sq,'first');add(sq,'second');let now=NOW,sends=0;
  const worker=createAuthOnlyWorker({clock:()=>now,fetchImpl:async()=>{
   sends++;
   if(sends===1){now+=61_000;}
   else assert.equal(sq.prepare("SELECT claimed_until FROM seed_sync_notices WHERE notice_id='second'").get().claimed_until,now+60_000);
   return Response.json({messageId:'synthetic-accepted'},{status:201});
  }});
  await run(worker,envFor(db));assert.equal(sends,2);
  assert.equal(sq.prepare('SELECT count(*) n FROM seed_sync_notices WHERE delivered_at IS NOT NULL').get().n,2);
 }finally{sq.close();}
});
