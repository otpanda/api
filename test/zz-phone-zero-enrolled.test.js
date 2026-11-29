import test from 'node:test';import assert from 'node:assert/strict';
import{database}from'./sqlite-helper.js';import{AccountIdentityService}from'../src/account-identity.js';import{PasskeySignupService}from'../src/passkey-signup.js';import{DeviceSessionService}from'../src/device-sessions.js';import{authenticator}from'./passkey-fixture.js';
import{DurableDeviceKeys}from'../src/durable-device-keys.js';import{EnrolledApprovals,approvalAction,approveBinding,fingerprint}from'../src/enrolled-approvals.js';import{createApprovalsHttp}from'../src/approvals-http.js';
import{AddPasskeyEnrollment}from'../src/additional-passkey.js';import{deviceProofMessage}from'../src/device-key-proof.js';import{hashText}from'../src/sessions.js';import{base64urlEncode}from'../src/tokens.js';
const NOW=1800000000000,API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
async function pair(){const k=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),j=await crypto.subtle.exportKey('jwk',k.publicKey),jwk={kty:j.kty,crv:j.crv,x:j.x,y:j.y};return{k,jwk,text:JSON.stringify(jwk),digest:await hashText(JSON.stringify(jwk))};}
async function fx(){
 const db=database(),a=authenticator();let now=NOW;const clock=()=>now,identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock}),e=await identity.issueEmailChallenge({purpose:'signup-email',email:'approve@example.test'}),c=await signup.begin({email:'approve@example.test',emailToken:e.token,binding:'fixture'}),account=await signup.finish({token:c.token,binding:'fixture',response:a.registration({expected:c.options.challenge})}),sessions=new DeviceSessionService(db,{clock});
 const mk=async kind=>{const i=await sessions.issue({proof:{...account,purpose:'authenticate',verifiedAt:now},clientKind:kind});return{...i,user:{...await sessions.authenticate(i.access)}};};
 const web=await mk('web'),phoneA=await mk('android'),phoneB=await mk('android');
 const A=await pair(),B=await pair();
 const keys=new DurableDeviceKeys(db,{clock}),approvals=new EnrolledApprovals(db,{clock,keys});
 const sign=async(P,c)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},P.k.privateKey,deviceProofMessage(c))));
 // approve a pending request from phone A
 const approve=async(changeId,over={})=>{const b=await approvals.approveBegin({user:phoneA.user,changeId,keyId:'key-a'});if(!b)return;return approvals.approveFinish({user:phoneA.user,changeId,token:b.token,signature:await sign(A,b.challenge),...over});};
 return{db,a,account,sessions,web,phoneA,phoneB,A,B,keys,approvals,sign,approve,setNow:n=>{now=n;},clock,rows:()=>db.sqlite.prepare('SELECT * FROM enrolled_approvals').all()};
}
test('ZERO enrolled phones + one passkey: android add-request is refused by the server',async()=>{const f=await fx();try{
 const n=f.db.sqlite.prepare('SELECT (SELECT count(*) FROM durable_device_keys) k,(SELECT count(*) FROM passkey_credentials WHERE revoked_at IS NULL) p').get();
 console.log('FIXTURE durable_keys=%d active_passkeys=%d',n.k,n.p);
 assert.equal(n.k,0);assert.ok(n.p>=1);
 const direct=await f.approvals.requestDeviceKeyAdd({user:f.phoneB.user,publicJwk:f.B.jwk});
 console.log('DIRECT result=',direct,'rows=',f.rows().length);assert.equal(direct,undefined);assert.equal(f.rows().length,0);
 const http=createApprovalsHttp({db:f.db,sessions:f.sessions,approvals:f.approvals,clock:f.clock});
 const res=await http.fetch(new Request(API+'/v1/manage/device-key/add-request',{method:'POST',headers:{Authorization:'Bearer '+f.phoneB.access,'Content-Type':'application/json'},body:JSON.stringify({publicJwk:f.B.jwk})}),{clientAddress:'192.0.2.7'});
 console.log('HTTP status=',res.status,'body=',await res.text(),'rows=',f.rows().length);
 assert.equal(res.status,409);assert.equal(f.rows().length,0);
 // control: same call succeeds once ONE enrolled phone exists
 f.db.sqlite.prepare('INSERT INTO durable_device_keys(key_id,owner_id,public_jwk,generation,created_at,public_key_digest) VALUES(?,?,?,?,?,?)').run('key-a',f.account.ownerId,f.A.text,0,NOW,f.A.digest);
 const ok=await f.approvals.requestDeviceKeyAdd({user:f.phoneB.user,publicJwk:f.B.jwk});console.log('CONTROL with one enrolled phone: ',ok&&Object.keys(ok));assert.ok(ok&&ok.changeId);
}finally{f.db.sqlite.close();}});
