import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { PasskeySignupService } from '../src/passkey-signup.js';
import { AccountIdentityService } from '../src/account-identity.js';
import { DeviceSessionService } from '../src/device-sessions.js';
import { ExtraVerification, ACTION, matchSet } from '../src/extra-verification.js';
import { hashText } from '../src/sessions.js';
import { authenticator } from './passkey-fixture.js';
const NOW=1_800_000_000_000,CH='a'.repeat(43),B1='1'.repeat(64);
async function setup(){
 const db=database();let now=NOW;
 const identity=new AccountIdentityService(db,{clock:()=>now}),signup=new PasskeySignupService(db,{clock:()=>now});
 const {token}=await identity.issueEmailChallenge({purpose:'signup-email',email:'a@example.com'});
 const c=await signup.begin({email:'a@example.com',emailToken:token,binding:'binding'}),a=authenticator();
 const account=await signup.finish({token:c.token,binding:'binding',response:a.registration({expected:c.options.challenge})});
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('g1',?,'google','https://accounts.google.com','sub-1','a@example.com',?)").run(account.ownerId,NOW);
 // NOTE: no localVerification injected. The number-match path must not need it.
 const sessions=new DeviceSessionService(db,{clock:()=>now}),ev=new ExtraVerification(db,{clock:()=>now});
 const credentialId=db.sqlite.prepare('SELECT credential_id c FROM passkey_credentials').get().c;
 const google={ownerId:account.ownerId,generation:account.generation,verifiedAt:NOW,purpose:'authenticate',authMethod:'google',issuer:'https://accounts.google.com',subject:'sub-1'};
 const step=async action=>({ownerId:account.ownerId,credentialId,generation:account.generation,verifiedAt:now,purpose:'step-up',actionDigest:await hashText(action)});
 const old=await sessions.issue({proof:google,clientKind:'web',browserBindingDigest:'3'.repeat(64)});
 assert.ok(await ev.enable({proof:await step(ACTION.enable),warningAccepted:true}));
 now=NOW+1000;
 return {db,ev,sessions,old,google,owner:account.ownerId,gen:account.generation,setNow:v=>now=v,args:{ownerId:account.ownerId,generation:account.generation,issuer:'https://accounts.google.com',subject:'sub-1',challenge:CH,browserBindingDigest:B1,remember:true,context:'envelope'}};
}
const U=(x,deviceId)=>({ownerId:x.owner,deviceId,generation:x.gen});
const wrongOf=(choices,n)=>choices.find(c=>c!==n);
async function viewNumber(x,p){return (await x.ev.poll({token:p.token,browserBindingDigest:B1})).number;}
test('matchSet: three distinct two-digit choices containing the number',()=>{for(let i=0;i<500;i++){const m=matchSet();assert.equal(new Set(m.choices).size,3);assert.ok(m.choices.includes(m.number));for(const c of m.choices)assert.match(c,/^[1-9][0-9]$/);}});
test('right number approves with no localVerification; requester sees number, approver list does not carry it separately',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args),n=await viewNumber(x,p);assert.match(n,/^[1-9][0-9]$/);
 assert.equal(p.number,undefined,'createPending result must not carry the number into the redirect');
 const list=await x.ev.listForClient(U(x,x.old.deviceId));assert.equal(list.length,1);assert.deepEqual(Object.keys(list[0]).sort(),['choices','createdAt','expiresAt','expiresInMs','pendingId']);
 assert.equal(list[0].expiresInMs,p.expiresAt-(NOW+1000),'server-relative lifetime, so clients never compare absolute expiresAt to a local clock');assert.equal(list[0].choices.length,3);assert.ok(list[0].choices.includes(n));
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),'approved');
 assert.equal((await x.ev.poll({token:p.token,browserBindingDigest:B1})).status,'approved');
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),undefined,'replay');x.db.sqlite.close();
});
test('wrong number from an eligible approver denies terminally; the right number afterwards fails',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args),n=await viewNumber(x,p),w=wrongOf((await x.ev.listForClient(U(x,x.old.deviceId)))[0].choices,n);
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:w}),'denied');
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),undefined);
 assert.deepEqual(await x.ev.poll({token:p.token,browserBindingDigest:B1}),{status:'denied'});
 assert.equal((await x.ev.listForClient(U(x,x.old.deviceId))).length,0);x.db.sqlite.close();
});
test('explicit deny is terminal and hides the request',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args),n=await viewNumber(x,p);
 assert.equal(await x.ev.cancel({ownerId:x.owner,generation:x.gen,pendingId:p.pendingId}),true);
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),undefined);
 assert.deepEqual(await x.ev.poll({token:p.token,browserBindingDigest:B1}),{status:'denied'});x.db.sqlite.close();
});
test('expiry: no approval or deny-by-wrong-number after expiry; list empties',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args),n=await viewNumber(x,p);x.setNow(p.expiresAt);
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),undefined);
 assert.equal((await x.ev.listForClient(U(x,x.old.deviceId))).length,0);
 assert.deepEqual(await x.ev.poll({token:p.token,browserBindingDigest:B1}),{status:'expired'});x.db.sqlite.close();
});
test('eligibility: requester browser, later session, other owner, revoked, wrong generation, unknown device all get nothing and cannot deny by wrong number',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args),n=await viewNumber(x,p),w=wrongOf((await x.ev.listForClient(U(x,x.old.deviceId)))[0].choices,n);
 const row=(binding,created)=>{const id=crypto.randomUUID();x.db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at,browser_binding_digest) VALUES(?,?,'g1',?,'web',?,?,?,?)").run(id,x.owner,x.gen,created,created,NOW+9e9,binding);return id;};
 const same=row(B1,NOW+10),later=row('4'.repeat(64),NOW+5000);
 x.db.sqlite.prepare("INSERT INTO accounts(owner_id,created_at) VALUES('o2',1)").run();x.db.sqlite.prepare("INSERT INTO account_security(owner_id,generation) VALUES('o2',0)").run();
 x.db.sqlite.prepare("INSERT INTO account_emails VALUES('o2','b@example.com',1,1)").run();
 x.db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('g2','o2','google','https://accounts.google.com','sub-2','b@example.com',1)").run();
 const foreign=crypto.randomUUID();x.db.sqlite.prepare("INSERT INTO device_sessions(device_id,owner_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at,browser_binding_digest) VALUES(?,'o2','g2',0,'web',?,?,?,?)").run(foreign,NOW,NOW,NOW+9e9,'7'.repeat(64));
 const cases=[['requester browser',U(x,same)],['later session',U(x,later)],['unknown',U(x,'nope')],['foreign session on this owner',U(x,foreign)],['other owner id',{ownerId:'o2',deviceId:foreign,generation:0}],['wrong generation',{...U(x,x.old.deviceId),generation:x.gen+1}]];
 for(const [name,u] of cases){assert.deepEqual(await x.ev.listForClient(u),[],name+' list');for(const num of [n,w])assert.equal(await x.ev.decideWithNumber({...u,pendingId:p.pendingId,number:num}),undefined,name+' decide');}
 assert.equal((await x.ev.poll({token:p.token,browserBindingDigest:B1})).status,'waiting','ineligible attempts did not change the request');
 await x.sessions.revoke({ownerId:x.owner,deviceId:x.old.deviceId});
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),undefined,'revoked approver');
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:w}),undefined,'revoked approver wrong number does not deny');
 assert.equal((await x.ev.poll({token:p.token,browserBindingDigest:B1})).status,'waiting');x.db.sqlite.close();
});
test('number secrecy: only token plus the exact browser binding reveals it; not in list for other owners; malformed numbers rejected',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args),n=await viewNumber(x,p);
 assert.equal((await x.ev.poll({token:p.token,browserBindingDigest:'9'.repeat(64)})).number,undefined);
 assert.equal((await x.ev.poll({token:p.token.slice(0,-1)+(p.token.endsWith('A')?'B':'A'),browserBindingDigest:B1})).number,undefined);
 for(const bad of ['','1','100','0a','07',undefined,10,'1 ']) assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:bad}),undefined);
 assert.equal((await x.ev.poll({token:p.token,browserBindingDigest:B1})).status,'waiting');
 assert.ok(n);x.db.sqlite.close();
});
test('rows without a number (pre-migration) cannot be approved by number; old localVerification path stays fail-closed',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args);x.db.sqlite.prepare('UPDATE pending_logins SET match_number=NULL,match_choices=NULL').run();
 assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:'42'}),undefined);
 assert.equal(await x.ev.approveWithClient({...U(x,x.old.deviceId),pendingId:p.pendingId}),undefined);x.db.sqlite.close();
});
test('concurrent right and wrong decisions: exactly one terminal outcome',async()=>{
 const x=await setup(),p=await x.ev.createPending(x.args),n=await viewNumber(x,p),w=wrongOf((await x.ev.listForClient(U(x,x.old.deviceId)))[0].choices,n);
 const r=await Promise.all([x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:w})]);
 assert.equal(r.filter(Boolean).length,1);const s=(await x.ev.poll({token:p.token,browserBindingDigest:B1})).status;assert.ok(['approved','denied'].includes(s));x.db.sqlite.close();
});
test('HTTP: status lists choices for eligible session, approve by number, wrong number 403 denied, notify fired and never fails the flow',async()=>{
 const {createExtraVerificationHttp}=await import('../src/extra-verification-http.js');
 const x=await setup(),events=[];let boom=false;
 const h=createExtraVerificationHttp({db:x.db,sessions:x.sessions,clock:()=>NOW+1000,service:x.ev,notify:async e=>{events.push(e);if(boom)throw Error('hub down');}});
 const call=(action,value)=>h.fetch(new Request('https://otpanda-api.abrahammurciano.workers.dev/v1/manage/security/'+action,{method:value===undefined?'GET':'POST',headers:{Origin:'https://otpanda.github.io',Authorization:'Bearer '+x.old.access,...(value===undefined?{}:{'Content-Type':'application/json'})},...(value===undefined?{}:{body:JSON.stringify(value)})}),{clientAddress:'synthetic'});
 const p=await x.ev.createPending(x.args),n=await viewNumber(x,p);
 let r=await call('status');assert.equal(r.status,200);let b=await r.json();assert.equal(b.pending.length,1);assert.equal(b.pending[0].choices.length,3);assert.ok(b.pending[0].expiresInMs>0);
 const w=wrongOf(b.pending[0].choices,n);
 r=await call('approve',{pendingId:p.pendingId,number:w});assert.equal(r.status,403);assert.deepEqual(await r.json(),{error:'wrong_number',status:'denied'});assert.equal(events.at(-1).status,'denied');
 assert.equal((await (await call('status')).json()).pending.length,0);
 const q=await x.ev.createPending(x.args),m=await viewNumber(x,q);boom=true;
 r=await call('approve',{pendingId:q.pendingId,number:m});assert.equal(r.status,200,'notify failure must not fail approval');
 r=await call('approve',{pendingId:q.pendingId,number:m});assert.equal(r.status,403,'replay');
 r=await call('approve',{pendingId:q.pendingId,number:m,extra:1});assert.equal(r.status,503,'unknown shape falls to the legacy gated path');
 r=await call('approve',{pendingId:q.pendingId});assert.equal(r.status,503,'legacy approve without number stays unavailable');
 x.db.sqlite.close();
});
test('END TO END: number-approved pending completes issuance once; refused if approver revoked, generation changed, or never matched',async()=>{
 const mk=async()=>{const x=await setup();const p=await x.ev.createPending(x.args),tok=await x.ev.parseToken(p.token),n=await viewNumber(x,p);return{x,p,tok,n};};
 const login=(x,tok)=>x.sessions.issueBrowserLogin({proof:{...x.google,verifiedAt:NOW+1000},browserBindingDigest:B1,priorRefresh:undefined,challenge:CH,redirectUri:'https://otpanda.github.io/app/',deadline:NOW+61000,protection:{pending:{id:tok.id,digest:tok.digest}}});
 {const {x,p,tok,n}=await mk();assert.equal(await login(x,tok),undefined,'unapproved');
  assert.equal(await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n}),'approved');
  assert.ok(await login(x,tok),'approved by number issues a session');assert.equal(await login(x,tok),undefined,'single use');x.db.sqlite.close();}
 {const {x,p,tok,n}=await mk();await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n});await x.sessions.revoke({ownerId:x.owner,deviceId:x.old.deviceId});assert.equal(await login(x,tok),undefined,'approver revoked after approval');x.db.sqlite.close();}
 {const {x,p,tok,n}=await mk();await x.ev.decideWithNumber({...U(x,x.old.deviceId),pendingId:p.pendingId,number:n});x.db.sqlite.prepare('UPDATE account_security SET generation=generation+1').run();assert.equal(await login(x,tok),undefined,'generation changed');x.db.sqlite.close();}
 {const {x,p,tok}=await mk();x.db.sqlite.prepare("UPDATE pending_logins SET approved_at=?,approval_method='client',approver_device_id=?").run(NOW+1000,x.old.deviceId);assert.equal(await login(x,tok),undefined,'client approval without number match or local verification stays refused');x.db.sqlite.close();}
});
