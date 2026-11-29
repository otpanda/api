// Exact positive replay contract for the first-passkey enrollment finish: a committed
// finish settles the IDENTICAL request from a durable receipt while the account stays
// eligible; unknown or changed requests stay the generic refusal. Receipt window is the
// bounded 30-day horizon aligned with the native exchange outcome receipts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { FirstPasskeyEnrollment } from '../src/first-passkey-enrollment.js';
import { createFirstPasskeyHttp } from '../src/first-passkey-http.js';
import { cleanupIdentity } from '../src/identity-cleanup.js';
import { authenticator } from './passkey-fixture.js';
const NOW=1800000000000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
async function fx(){
 let now=NOW;const clock=()=>now,db=database();
 db.sqlite.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run('owner',NOW);
 db.sqlite.prepare('INSERT INTO account_emails VALUES(?,?,?,?)').run('owner','a@gmail.com',NOW,NOW);
 db.sqlite.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run('owner');
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('one','owner','google','https://accounts.google.com','one','a@gmail.com',?)").run(NOW);
 const sessions=new DeviceSessionService(db,{clock}),proof={authMethod:'google',issuer:'https://accounts.google.com',subject:'one',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW};
 const web=await sessions.issue({proof,clientKind:'web'}),user={ownerId:'owner',deviceId:web.deviceId,generation:0};
 const service=new FirstPasskeyEnrollment(db,{clock}),grant=await service.issue({...proof,...user});assert.ok(grant);
 const a=authenticator();
 const http=createFirstPasskeyHttp({db,sessions,clock,enrollment:service});
 const call=(op,body,headers={})=>http.fetch(new Request(API+'/v1/manage/first-passkey/'+op,{method:'POST',headers:{'content-type':'application/json',origin:APP,authorization:'Bearer '+web.access,'x-otpanda-enrollment':grant.token,...headers},body:JSON.stringify(body)}),{clientAddress:'2.2.2.2'});
 const count=(q,...p)=>db.sqlite.prepare(q).get(...p).n;
 return{db,clock,setNow:v=>now=v,service,grant,user,a,call,count,proof};
}
const begin=async f=>{const c=await f.service.begin({user:f.user,grant:f.grant.token});assert.ok(c);return c;};
test('real HTTP: exact finish replay returns the same strict registered; changed response or grant stays the generic refusal; receipt binds the exact request',async()=>{
 const f=await fx();
 const b=await f.call('begin',{}),bj=await b.json();assert.equal(b.status,200);
 const response=f.a.registration({expected:bj.options.challenge});
 const fin=await f.call('finish',{token:bj.token,response});assert.equal(fin.status,200);assert.deepEqual(await fin.json(),{status:'registered'});
 const replay=await f.call('finish',{token:bj.token,response});assert.equal(replay.status,200);assert.deepEqual(await replay.json(),{status:'registered'},'exact request settles from the receipt');
 const r=f.db.sqlite.prepare('SELECT * FROM first_passkey_receipts').get();
 assert.equal(r.owner_id,'owner');assert.equal(r.session_device_id,f.user.deviceId);assert.equal(r.generation,0);assert.equal(r.credential_id,f.a.credential.id);assert.equal(r.result_json,'{"status":"registered"}');
 assert.equal(r.expires_at-r.created_at,30*24*60*60*1000,'bounded 30-day receipt window');
 assert.equal(f.count('SELECT count(*) n FROM passkey_credentials'),1);assert.equal(f.count('SELECT count(*) n FROM google_enrollment_grants WHERE consumed_at IS NOT NULL'),1);
 // Same ceremony token, different response bytes: never the stored receipt.
 const changed=await f.call('finish',{token:bj.token,response:authenticator().registration({expected:bj.options.challenge})});
 assert.equal(changed.status,403);assert.deepEqual(await changed.json(),{error:'reauthenticate'});
});
test('same ceremony token with a different valid grant never settles the receipt',async()=>{
 const f=await fx(),g2=await f.service.issue({...f.proof,...f.user});assert.ok(g2,'second grant issuable before any method exists');
 const c=await begin(f),response=f.a.registration({expected:c.options.challenge});
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),true);
 assert.equal(await f.service.finish({user:f.user,grant:g2.token,token:c.token,response}),false,'grant identity is part of the receipt binding');
});
test('grant survives a failed commit (in-place claim, not consume-by-delete); retry after restore succeeds',async()=>{
 const f=await fx(),c=await begin(f);
 f.db.sqlite.prepare('UPDATE account_security SET generation=1').run();
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response:f.a.registration({expected:c.options.challenge})}),false);
 assert.equal(f.count('SELECT count(*) n FROM google_enrollment_grants WHERE consumed_at IS NOT NULL'),0,'grant not consumed by the rolled-back commit');
 assert.equal(f.count('SELECT count(*) n FROM first_passkey_receipts'),0);assert.equal(f.count('SELECT count(*) n FROM passkey_credentials'),0);
 f.db.sqlite.prepare('UPDATE account_security SET generation=0').run();
 const c2=await begin(f);
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c2.token,response:f.a.registration({expected:c2.options.challenge})}),true,'same grant enrolls after the failed attempt');
});
test('concurrent identical finishes commit once; the loser settles from the receipt on retry',async()=>{
 const f=await fx(),c=await begin(f),response=f.a.registration({expected:c.options.challenge});
 const rs=await Promise.all([f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response})]);
 assert.ok(rs.filter(Boolean).length>=1);
 assert.equal(f.count('SELECT count(*) n FROM passkey_credentials'),1);assert.equal(f.count('SELECT count(*) n FROM first_passkey_receipts'),1);
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),true,'exact replay after the race');
});
test('two ceremonies racing for one grant: exactly one commits, the loser stays unknown and can never replay',async()=>{
 const f=await fx(),c1=await begin(f),c2=await begin(f),other=authenticator();
 const rs=await Promise.all([
  f.service.finish({user:f.user,grant:f.grant.token,token:c1.token,response:f.a.registration({expected:c1.options.challenge})}),
  f.service.finish({user:f.user,grant:f.grant.token,token:c2.token,response:other.registration({expected:c2.options.challenge})}),
 ]);
 assert.equal(rs.filter(Boolean).length,1);
 assert.equal(f.count('SELECT count(*) n FROM passkey_credentials'),1);assert.equal(f.count('SELECT count(*) n FROM first_passkey_receipts'),1);
 const loser=rs[0]?{c:c2,a:other}:{c:c1,a:f.a};
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:loser.c.token,response:loser.a.registration({expected:loser.c.options.challenge})}),false,'loser ceremony has no receipt and the grant is gone');
});
test('receipt replay re-checks live eligibility: revoked link, credential, session or generation change refuses without side effects',async()=>{
 for(const m of ['link','credential','session','generation']){
  const f=await fx(),c=await begin(f),response=f.a.registration({expected:c.options.challenge});
  assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),true,m+' setup');
  f.db.sqlite.prepare({link:'UPDATE provider_identities SET revoked_at=1',credential:'UPDATE passkey_credentials SET revoked_at=1',session:'UPDATE device_sessions SET revoked_at=1',generation:'UPDATE account_security SET generation=1'}[m]).run();
  assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),false,m);
  assert.equal(f.count('SELECT count(*) n FROM first_passkey_receipts'),1,m+': refusal writes nothing');
 }
});
test('receipt is self-contained: it settles after the grant row is swept, then dies at its own horizon',async()=>{
 const f=await fx(),c=await begin(f),response=f.a.registration({expected:c.options.challenge});
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),true);
 f.db.sqlite.prepare('DELETE FROM google_enrollment_grants').run();
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),true,'no grant row needed to settle');
 f.db.sqlite.prepare('UPDATE first_passkey_receipts SET expires_at=?').run(NOW+1000);
 f.setNow(NOW+2000);
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response}),false,'expired receipt no longer settles');
 await cleanupIdentity({db:f.db,clock:f.clock,limit:100});
 assert.equal(f.count('SELECT count(*) n FROM first_passkey_receipts'),0,'swept by the usual cleanup');
});
test('unknown token or grant never settles and writes nothing',async()=>{
 const f=await fx();
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:'otpda_'+'C'.repeat(55),response:f.a.registration({})}),false);
 assert.equal(await f.service.finish({user:f.user,grant:'otpda_'+'D'.repeat(55),token:'otpda_'+'C'.repeat(55),response:f.a.registration({})}),false);
 assert.equal(f.count('SELECT count(*) n FROM first_passkey_receipts'),0);
 assert.equal(f.count('SELECT count(*) n FROM google_enrollment_grants WHERE consumed_at IS NOT NULL'),0);
});
test('migration 0074 adds the receipt table on a populated database without touching existing rows, with enforced bounds',()=>{
 const db=database(':memory:',{skip:['0074_first_passkey_receipts.sql']});
 try{
  const run=(s,...p)=>db.sqlite.prepare(s).run(...p);
  run('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)','owner',NOW);
  run("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('one','owner','google','i','s','e',?)",NOW);
  run("INSERT INTO device_sessions(device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES('dev1','owner',NULL,'one',0,'web',?,?,?)",NOW,NOW,NOW+10**7);
  run("INSERT INTO google_enrollment_grants(grant_id,secret_digest,owner_id,device_id,generation,issuer,subject,created_at,expires_at) VALUES('g1',?,'owner','dev1',0,'i','s',?,?)",'a'.repeat(64),NOW,NOW+1);
  run("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES('cred1','owner',x'00',0,'[]','singleDevice',0,?)",NOW);
  const before={grants:db.sqlite.prepare('SELECT * FROM google_enrollment_grants').all(),creds:db.sqlite.prepare('SELECT * FROM passkey_credentials').all()};
  db.migrate('0074_first_passkey_receipts.sql');
  assert.deepEqual(db.sqlite.prepare('SELECT * FROM google_enrollment_grants').all(),before.grants,'grunts untouched');
  assert.deepEqual(db.sqlite.prepare('SELECT * FROM passkey_credentials').all(),before.creds,'credentials untouched');
  assert.deepEqual(db.sqlite.prepare('PRAGMA foreign_key_check').all(),[]);
  run("INSERT INTO first_passkey_receipts(challenge_id,secret_digest,grant_id,grant_digest,owner_id,session_device_id,generation,credential_id,request_digest,result_json,created_at,expires_at) VALUES('c1',?,'g1',?,'owner','dev1',0,'cred1',?,? ,?,?)",'a'.repeat(64),'b'.repeat(64),'c'.repeat(64),'{"status":"registered"}',NOW,NOW+2592000000);
  assert.throws(()=>run("INSERT INTO first_passkey_receipts(challenge_id,secret_digest,grant_id,grant_digest,owner_id,session_device_id,generation,credential_id,request_digest,result_json,created_at,expires_at) VALUES('c2',?,'g1',?,'owner','dev1',0,'cred1',?,? ,?,?)",'a'.repeat(64),'b'.repeat(64),'c'.repeat(64),'{}',NOW,NOW+2592000001),'receipt horizon bounded');
  assert.throws(()=>run("INSERT INTO first_passkey_receipts(challenge_id,secret_digest,grant_id,grant_digest,owner_id,session_device_id,generation,credential_id,request_digest,result_json,created_at,expires_at) VALUES('c1',?,'g1',?,'owner','dev1',0,'cred1',?,? ,?,?)",'a'.repeat(64),'b'.repeat(64),'c'.repeat(64),'{}',NOW,NOW+1),'one receipt per ceremony');
 }finally{db.sqlite.close();}
});

test('independent: invalid UV spends only the ceremony; retained grant cannot outlive original expiry', async()=>{
 const f=await fx(),c=await begin(f);
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response:{id:'invalid'}}),false);
 assert.equal(f.count('SELECT count(*) n FROM passkey_ceremonies'),0,'one verification attempt per ceremony');
 assert.equal(f.count('SELECT count(*) n FROM google_enrollment_grants WHERE consumed_at IS NULL'),1,'failed verification is not a completed registration');
 assert.equal(f.count('SELECT count(*) n FROM first_passkey_receipts'),0);
 const c2=await begin(f);
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c.token,response:f.a.registration({expected:c.options.challenge})}),false,'spent ceremony never retries');
 assert.equal(await f.service.finish({user:f.user,grant:f.grant.token,token:c2.token,response:f.a.registration({expected:c2.options.challenge})}),true,'fresh OS ceremony still required');
 const expired=await fx(),old=await begin(expired);
 expired.setNow(NOW+120000);
 assert.equal(await expired.service.begin({user:expired.user,grant:expired.grant.token}),undefined);
 assert.equal(await expired.service.finish({user:expired.user,grant:expired.grant.token,token:old.token,response:expired.a.registration({expected:old.options.challenge})}),false);
 assert.equal(expired.count('SELECT count(*) n FROM first_passkey_receipts'),0);
});
