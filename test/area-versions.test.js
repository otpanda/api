// app#725: one version per area, bumped inside the transaction that changes it.
// The client holds these, sends them on resume or reconnect, and refetches only
// the areas that moved. A missed bump leaves a device falsely current, which is
// worse than a false "changed", so the fan-out (owner plus every reader of the
// entry) is what most of this file pins.
import test from 'node:test';import assert from 'node:assert/strict';
import{database}from'./sqlite-helper.js';import{AccountIdentityService}from'../src/account-identity.js';import{PasskeySignupService}from'../src/passkey-signup.js';import{DeviceSessionService}from'../src/device-sessions.js';import{authenticator}from'./passkey-fixture.js';
import{createAreaVersionsHttp,AREA_NAMES}from'../src/area-versions-http.js';
import{isIdentityPath,createIdentityEdgeHost}from'../src/identity-edge-host.js';import{createIdentityRuntime}from'../src/identity-runtime.js';
const NOW=1800000000000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
async function acct(db,email,clock){
 const a=authenticator(),identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock}),e=await identity.issueEmailChallenge({purpose:'signup-email',email}),c=await signup.begin({email,emailToken:e.token,binding:'b-'+email});
 return signup.finish({token:c.token,binding:'b-'+email,response:a.registration({expected:c.options.challenge})});
}
async function fx(){
 const db=database(),clock=()=>NOW,sessions=new DeviceSessionService(db,{clock});
 const account=await acct(db,'own@example.test',clock),other=await acct(db,'rcpt@example.test',clock);
 const web=await sessions.issue({proof:{...account,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 const o=account.ownerId,r=other.ownerId;
 const exec=(sql,...args)=>db.sqlite.prepare(sql).run(...args);
 const entry=(id,owner=o)=>exec('INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES (?,?,?,?,?)',id,owner,'test','Label '+id,NOW);
 const versions=owner=>Object.fromEntries(AREA_NAMES.map(area=>[area,db.sqlite.prepare('SELECT version FROM area_versions WHERE account_id=? AND area=?').get(owner,area)?.version??0]));
 const http=createAreaVersionsHttp({db,sessions,clock,native:true});
 const get=(token,query='',{origin=APP,method='GET'}={})=>http.fetch(new Request(API+'/v1/manage/versions'+query,{method,headers:{...(origin?{Origin:origin}:{}),Authorization:'Bearer '+token}}));
 return{db,o,r,web,exec,entry,versions,http,get,sessions};
}
const bump=(before,after)=>AREA_NAMES.filter(a=>after[a]!==before[a]);

test('each area moves on its own tables, and only that area',async()=>{const f=await fx();try{
 // Signing up writes the email and the passkey, so the account area is already above zero here.
 // The other three have no row at all, which reads as zero.
 const start=f.versions(f.o);
 assert.deepEqual({entries:start.entries,organization:start.organization,sources:start.sources},{entries:0,organization:0,sources:0},'a missing row reads as zero');

 let before=f.versions(f.o);f.entry('e1');let after=f.versions(f.o);
 assert.deepEqual(bump(before,after),['entries']);

 before=after;f.exec("UPDATE entries SET label='Renamed' WHERE entry_id='e1'");after=f.versions(f.o);
 assert.deepEqual(bump(before,after),['entries'],'a rename is a display change');

 before=after;f.exec('INSERT INTO personal_organization(viewer_id,revision,updated_at) VALUES (?,0,?)',f.o,NOW);after=f.versions(f.o);
 assert.deepEqual(bump(before,after),['organization'],'the organization document is its own area');

 before=after;f.exec('INSERT INTO personal_tags(viewer_id,tag_id,label) VALUES (?,?,?)',f.o,'t1','Work');after=f.versions(f.o);
 assert.deepEqual(bump(before,after),['organization']);

 before=after;f.exec('INSERT INTO sources(source_id,owner_id,kind,label,created_at) VALUES (?,?,?,?,?)','s1',f.o,'gmail','Mail',NOW);after=f.versions(f.o);
 assert.deepEqual(bump(before,after),['sources']);

 before=after;f.exec('UPDATE accounts SET created_at=created_at WHERE owner_id=?',f.o);after=f.versions(f.o);
 assert.deepEqual(bump(before,after),['account']);

 before=after;f.exec('DELETE FROM entries WHERE entry_id=?','e1');after=f.versions(f.o);
 assert.deepEqual(bump(before,after),['entries'],'a delete moves the list');
}finally{f.db.sqlite.close();}});

test('a change to an entry moves every reader of it, not only the owner',async()=>{const f=await fx();try{
 f.entry('e1');
 f.exec('INSERT INTO entry_shares(entry_id,recipient_id,created_at) VALUES (?,?,?)','e1',f.r,NOW);
 let before=f.versions(f.r);f.exec("UPDATE entries SET label='Owner edit' WHERE entry_id='e1'");let after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries'],'the owner edited it, the recipient must refetch');

 before=after;f.exec('INSERT INTO totp_seeds(owner_id,entry_id,envelope,created_at,updated_at) VALUES (?,?,?,?,?)',f.o,'e1','{}',NOW,NOW);after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries'],'the TOTP flag a shared row shows comes from the seed');

 before=after;f.exec("UPDATE entry_shares SET revoked_at=? WHERE entry_id='e1' AND recipient_id=?",NOW+1,f.r);after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries'],'a revoked share removes the entry from the recipient');

 before=after;f.exec('DELETE FROM entries WHERE entry_id=?','e1');after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries'],'a delete reaches the readers captured before the cascade');

 const stale=f.db.sqlite.prepare('SELECT count(*) AS n FROM area_versions WHERE account_id=? AND area=?').get(f.o,'entries').n;
 assert.ok(stale>=1,'the owner keeps their own version row');
}finally{f.db.sqlite.close();}});

test('a recipient exclusion and a delegated grant move the affected account',async()=>{const f=await fx();try{
 f.entry('e1');
 f.exec('INSERT INTO entry_shares(entry_id,recipient_id,created_at) VALUES (?,?,?)','e1',f.r,NOW);
 let before=f.versions(f.r);f.exec('INSERT INTO recipient_entry_exclusions(recipient_id,entry_id,created_at) VALUES (?,?,?)',f.r,'e1',NOW);let after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries'],'the recipient hid the entry, their list changed');

 before=after;f.exec('INSERT INTO recipient_access_generations(recipient_id,entry_id,generation) VALUES (?,?,1)',f.r,'e1');after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries'],'a new incarnation of the same entry');

 before=after;f.exec("INSERT INTO access_grants(grant_id,owner_id,grantee_id,mode,created_at,granted_at) VALUES ('g1',?,?,'all',?,?)",f.o,f.r,NOW,NOW);after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries'],'a grant adds entries to the grantee, and grants are readers');

 before=after;f.exec("UPDATE access_grants SET revoked_at=? WHERE grant_id='g1'",NOW+1);after=f.versions(f.r);
 assert.deepEqual(bump(before,after),['entries']);
}finally{f.db.sqlite.close();}});

test('the account area moves on the four tables the account read shows',async()=>{const f=await fx();try{
 const moved=async(sql,...args)=>{const before=f.versions(f.o);f.exec(sql,...args);const after=f.versions(f.o);return bump(before,after);};
 assert.deepEqual(await moved("UPDATE account_emails SET email='new@example.test' WHERE owner_id=?",f.o),['account'],'the email shown');
 assert.deepEqual(await moved('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES (?,?,?,0,?,?,1,?)','cred1',f.o,new Uint8Array([1,2,3]),'[]','multiDevice',NOW),['account'],'a passkey add');
 assert.deepEqual(await moved('UPDATE passkey_credentials SET revoked_at=? WHERE credential_id=?',NOW+1,'cred1'),['account'],'a passkey revoke');
 assert.deepEqual(await moved('INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES (?,?,?,?,?,?,?)','g1',f.o,'google','https://accounts.google.com','sub-1','new@example.test',NOW),['account'],'a Google link');
 assert.deepEqual(await moved('UPDATE provider_identities SET revoked_at=? WHERE identity_id=?',NOW+1,'g1'),['account'],'an unlink');
 assert.deepEqual(await moved('INSERT INTO durable_device_keys(key_id,owner_id,public_jwk,public_key_digest,generation,created_at) VALUES (?,?,?,?,0,?)','k1',f.o,'{}','digest-1',NOW),['account'],'a recovery device add');
 assert.deepEqual(await moved('UPDATE durable_device_keys SET revoked_at=? WHERE key_id=?',NOW+1,'k1'),['account'],'a recovery device revoke');
 assert.deepEqual(await moved('DELETE FROM durable_device_keys WHERE key_id=?','k1'),['account']);
 assert.deepEqual(await moved('UPDATE accounts SET created_at=created_at WHERE owner_id=?',f.o),['account']);
 // Sign-in bookkeeping must not bump the area: the counter and last_used_at move on every login,
 // and a bump there would make every device refetch the account read each time.
 assert.deepEqual(await moved('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES (?,?,?,0,?,?,1,?)','cred2',f.o,new Uint8Array([4]),'[]','multiDevice',NOW),['account']);
 assert.deepEqual(await moved('UPDATE passkey_credentials SET counter=7,last_used_at=? WHERE credential_id=?',NOW+2,'cred2'),[],'a sign-in is not an account change');
 assert.deepEqual(await moved('INSERT INTO durable_device_keys(key_id,owner_id,public_jwk,public_key_digest,generation,created_at) VALUES (?,?,?,?,0,?)','k2',f.o,'{}','digest-2',NOW),['account']);
 assert.deepEqual(await moved('UPDATE durable_device_keys SET last_used_at=? WHERE key_id=?',NOW+2,'k2'),[],'a proof check is not an account change');
 assert.deepEqual(await moved('UPDATE provider_identities SET picture=? WHERE identity_id=?','https://example.test/p.png','g1'),['account'],'the picture the shell shows');
}finally{f.db.sqlite.close();}});

test('the route answers the versions it holds and which areas moved',async()=>{const f=await fx();try{
 f.entry('e1');f.exec('INSERT INTO sources(source_id,owner_id,kind,label,created_at) VALUES (?,?,?,?,?)','s1',f.o,'gmail','Mail',NOW);
 const fresh=await f.get(f.web.access);
 assert.equal(fresh.status,200);
 assert.equal(fresh.headers.get('cache-control'),'no-store');
 const body=await fresh.json();
 assert.deepEqual(body.versions,{...f.versions(f.o),entries:1,sources:1},'the versions the server holds');
 assert.deepEqual(body.changed,AREA_NAMES,'a client with no versions refetches everything once');

 const held=Object.entries({...body.versions,entries:1,sources:1}).map(([k,v])=>k+'='+v).join('&');
 const current=await (await f.get(f.web.access,'?'+held)).json();
 assert.deepEqual(current.changed,[],'nothing moved since');

 const stale=await (await f.get(f.web.access,'?'+held.replace('entries=1','entries=0'))).json();
 assert.deepEqual(stale.changed,['entries'],'only the area that moved');

 f.exec('INSERT INTO personal_organization(viewer_id,revision,updated_at) VALUES (?,0,?)',f.o,NOW);
 assert.deepEqual((await (await f.get(f.web.access,'?'+held)).json()).changed,['organization']);
}finally{f.db.sqlite.close();}});

test('the route refuses a malformed version, an unknown area and unauthenticated callers',async()=>{const f=await fx();try{
 assert.equal((await f.get(f.web.access,'?entries=abc')).status,400);
 assert.equal((await f.get(f.web.access,'?entries=-1')).status,400);
 assert.equal((await f.get(f.web.access,'?codes=3')).status,400,'codes are not an area');
 assert.equal((await f.get('not-a-token')).status,401);
 assert.equal((await f.get(f.web.access,'',{origin:'https://evil.test'})).status,403);
 assert.equal((await f.get(f.web.access,'',{method:'POST'})).status,405);
 assert.equal((await f.get(f.web.access,'',{origin:null})).status,401,'an android token with an Origin is refused');
}finally{f.db.sqlite.close();}});

test('the route is reachable at every layer in front of it',async()=>{
 assert.ok(isIdentityPath('/v1/manage/versions'),'the edge routes it');
 const {readFileSync}=await import('node:fs');
 const {default:worker}=await import('../src/auth-only-worker.js');
 const cfg=JSON.parse(readFileSync('wrangler.jsonc','utf8').replace(/^\s*\/\/.*$/gm,''));
 const crypto=await import('node:crypto');
 const key=crypto.randomBytes(32).toString('base64url'),yes={limit:async()=>({success:true})};
 const db=database();
 try{
  const env={...cfg.vars,DEPLOYMENT_STAGE:'auth-only',DB:db,ENCRYPTION_KEYRING:JSON.stringify([{id:'k1',key}]),ACTIVE_KEY_ID:'k1',CONTEXT_DIGEST_SECRET:key,CONTEXT_DIGEST_KEYRING:JSON.stringify([{id:'k1',key}]),...Object.fromEntries(['SIGNUP_ADDRESS_LIMIT','SIGNUP_GLOBAL_LIMIT','SIGNUP_VERIFY_ADDRESS_LIMIT','SIGNUP_VERIFY_GLOBAL_LIMIT','IDENTITY_ADDRESS_LIMIT','IDENTITY_AUTH_GLOBAL_LIMIT','IDENTITY_READ_GLOBAL_LIMIT'].map(k=>[k,yes]))};
  const response=await worker.fetch(new Request(API+'/v1/manage/versions',{method:'GET',headers:{Origin:APP,Authorization:'Bearer not-a-real-token'}}),env);
  const text=await response.text();
  assert.notEqual(response.status,404,'the deployed worker routes it: '+text);
 }finally{db.sqlite.close();}
});

// The layer that answers in production: through the edge host and the real runtime, a bogus bearer must
// reach auth (401), never the router's 404 (api#262 shipped two routes that were routed nowhere).
test('the route reaches auth through the edge and the real runtime',async()=>{
 const db=database(),yes={limit:async()=>({success:true})};
 try{
  const runtime=createIdentityRuntime({db,keys:{},activeKeyId:'k',trustedRequestKey:async()=>'203.0.113.9',clock:()=>NOW,native:true});
  const edge=createIdentityEdgeHost({nativeApi:true,resolveTrustedIngress:()=>'192.0.2.1',edgeAddress:yes,edgeAuthGlobal:yes,edgeReadGlobal:yes,initialize:async()=>runtime});
  for(const origin of [APP,null]){
   const response=await edge.fetch(new Request(API+'/v1/manage/versions',{method:'GET',headers:{...(origin?{Origin:origin}:{}),Authorization:'Bearer not-a-real-token'}}));
   const text=await response.text();
   assert.notEqual(response.status,404,'routed nowhere: '+text);
   assert.equal(response.status,401,'should fail at auth: '+text);
  }
 }finally{db.sqlite.close();}
});
