import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {PhoneSigninService,APPROVE_ACTION,REQUEST_TTL} from '../src/phone-signin.js';
import {PasskeyService} from '../src/passkey-service.js';
import {DurableDeviceKeys} from '../src/durable-device-keys.js';
import {CodeCipher} from '../src/code-cipher.js';
import {hashText} from '../src/sessions.js';
import {base64urlEncode,generateAccessToken,digestSecret,digestToHex} from '../src/tokens.js';
import {pkceChallenge} from '../src/browser-exchanges.js';
import {deviceProofMessage} from '../src/device-key-proof.js';
import {authenticator} from './passkey-fixture.js';
const NOW=1800000000000;
async function cipher(){const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);return new CodeCipher({keys:new Map([['v1',key]]),activeKeyId:'v1'});}
function insertPasskey(db,a,owner='owner'){db.sqlite.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)').run(a.credential.id,owner,a.credential.publicKey,0,'[]','singleDevice',0,NOW);}
async function requestKey(){const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);delete jwk.key_ops;delete jwk.ext;return{pair,jwk};}
const sign=async(pair,purpose,requestId,at)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,requestId,at])))));
function insertOwner(db,owner){db.sqlite.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run(owner,NOW);db.sqlite.prepare('INSERT INTO account_emails VALUES(?,?,?,?)').run(owner,owner+'@gmail.com',NOW,NOW);db.sqlite.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run(owner);db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES(?,?,?,?,?,?,?)").run('id-'+owner,owner,'google','https://accounts.google.com',owner,owner+'@gmail.com',NOW);}
async function setup(){
 const db=database();
 insertOwner(db,'owner');
 const pass=authenticator();insertPasskey(db,pass);
 const sessions=new DeviceSessionService(db,{clock:()=>NOW});
 const proof={authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW};
 const d=await sessions.issue({proof,clientKind:'web'});
 const service=new PhoneSigninService(db,{clock:()=>NOW,cipher:await cipher(),passkeys:new PasskeyService(db,{clock:()=>NOW})});
 return {db,service,sessions,pass,user:{ownerId:'owner',deviceId:d.deviceId,generation:0}};
}
// A REAL passkey step-up: the ceremony is bound to this exact request, claimed
// once inside decide, and the assertion is cryptographically verified.
const passkeyProof=async(x,requestId,{action=APPROVE_ACTION(requestId),binding=requestId,invalidSignature=false,owner='owner'}={})=>{
 x.ctr=(x.ctr??0)+1; // the authenticator signature counter is monotone per credential
 const ceremony=await x.service.passkeys.begin({purpose:'step-up',ownerId:owner,binding,action});
 return {kind:'passkey',token:ceremony.token,response:x.pass.assertion({expected:ceremony.options.challenge,invalidSignature,counter:x.ctr})};
};
// A REAL durable device-key step-up: an issued one-use challenge row plus the
// enrolled key's signature over the request-bound challenge.
const deviceKeyProof=async(x,requestId,{challenge=base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),expiresAt=NOW+120000,action=APPROVE_ACTION(requestId)}={})=>{
 const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',key.publicKey);delete jwk.key_ops;delete jwk.ext;
 const keyId='k-'+generateAccessToken().tokenId,actionDigest=await hashText(action);
 x.db.sqlite.prepare('INSERT INTO durable_device_keys(key_id,owner_id,public_jwk,generation,created_at,public_key_digest) VALUES(?,?,?,?,?,?)').run(keyId,'owner',JSON.stringify(jwk),0,NOW,await hashText(jwk.x+jwk.y));
 const secret=generateAccessToken();
 x.db.sqlite.prepare("INSERT INTO durable_device_challenges(challenge_id,secret_digest,binding_digest,key_id,owner_id,generation,purpose,action_digest,challenge,created_at,expires_at) VALUES(?,?,?,?,?,?,'step-up',?,?,?,?)").run(secret.tokenId,digestToHex(await digestSecret(secret.secret)),await hashText(x.user.deviceId),keyId,'owner',0,actionDigest,challenge,NOW,expiresAt);
 const c={purpose:'step-up',ownerId:'owner',keyId,generation:0,challenge,actionDigest,expiresAt};
 const signature=base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,deviceProofMessage(c))));
 return {kind:'device-key',keyId,challenge:c,signature};
};
const wrong=n=>n==='000000'?'000001':'000000';
const correctNumber=async(x,rk,requestId)=>(await x.service.answer({requestId,at:NOW,signature:await sign(rk.pair,'answer',requestId,NOW)})).number;
async function approved(x,rk,verifier){
 const b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge(verifier)});
 const s=await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 b.choices=s.choices;
 b.number=(await x.service.answer({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)})).number;
 await x.service.decide({user:x.user,requestId:b.requestId,number:b.number,proof:await passkeyProof(x,b.requestId)});
 return b;
}
test('begin stores state only with NO number; status and answer require request-key possession',async()=>{
 const x=await setup(),rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 assert.equal(b.number,undefined,'no number exists before attach');
 const row=x.db.sqlite.prepare('SELECT * FROM phone_signin_requests').get();
 assert.equal(row.number_digest,null);assert.equal(row.sealed_number,null);
 assert.equal(JSON.parse(x.db.sqlite.prepare('SELECT request_key_jwk j FROM phone_signin_requests').get().j).x,rk.jwk.x);
 assert.equal(await x.service.status({requestId:b.requestId,at:NOW,signature:'A'.repeat(86)}),undefined);
 assert.equal(await x.service.status({requestId:'x'.repeat(12),at:NOW,signature:await sign(rk.pair,'status','x'.repeat(12),NOW)}),undefined);
 assert.equal((await x.service.status({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)})).status,'pending');
 assert.equal(await x.service.answer({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)}),undefined,'nothing to recover before attach');
 const s=await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 assert.equal(s.choices.length,3);assert.equal(new Set(s.choices).size,3,'three distinct choices reach the approver channel');
 const a=await x.service.answer({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)});
 assert.ok(/^[0-9]{6}$/.test(a.number));assert.ok(s.choices.includes(a.number),'the requester channel learns exactly the correct choice');
 assert.ok(!JSON.stringify(x.db.sqlite.prepare('SELECT sealed_number n FROM phone_signin_requests').get().n).includes(a.number),'the correct number is sealed at rest');
 assert.equal(await x.service.answer({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)}),undefined);
});
test('scan consumes the single-use rendezvous token; unbound and foreign decisions are refused',async()=>{
 const x=await setup(),rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 // unbound request refuses every decision, even from the future approver
 assert.equal(await x.service.decide({user:x.user,requestId:b.requestId,deny:true}),undefined);
 assert.equal(await x.service.decide({user:x.user,requestId:b.requestId,number:wrong(b.number),proof:await passkeyProof(x,b.requestId)}),undefined);
 // the public request id alone authorizes no scan; a wrong token binds nothing
 assert.equal(await x.service.scan({user:x.user,requestId:b.requestId}),undefined);
 assert.equal(await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:'otpda_'+'x'.repeat(43)}),undefined);
 // a second VALID SESSION of another account presenting the real token CAN bind
 // (the QR capability is the authority) — so it must be the first and only bind
 insertOwner(x.db,'other');
 const otherSessions=new DeviceSessionService(x.db,{clock:()=>NOW});
 const od=await otherSessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'other',ownerId:'other',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 const other={ownerId:'other',deviceId:od.deviceId,generation:0};
 const sc=await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 assert.equal(sc.status,'bound');assert.equal(new Set(sc.choices).size,3);
 assert.equal(await x.service.scan({user:other,requestId:b.requestId,rendezvous:b.rendezvous}),undefined,'consumed token never rebinds');
 assert.equal(await x.service.decide({user:other,requestId:b.requestId,deny:true}),undefined,'other account can never decide');
 // a second device of the SAME owner cannot take over the binding
 const d2=await x.sessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 assert.equal(await x.service.scan({user:{...x.user,deviceId:d2.deviceId},requestId:b.requestId,rendezvous:b.rendezvous}),undefined,'consumed token never rebinds to a second device');
 assert.equal(await x.service.decide({user:{...x.user,deviceId:d2.deviceId},requestId:b.requestId,deny:true}),undefined,'unbound device can never deny');
 assert.deepEqual(await x.service.decide({user:x.user,requestId:b.requestId,deny:true}),{status:'denied'});
});
test('early deny is the bound approver rejection and needs no proof',async()=>{
 const x=await setup(),rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 x.db.sqlite.prepare('UPDATE device_sessions SET expires_at=?').run(NOW-1);
 assert.equal(await x.service.decide({user:x.user,requestId:b.requestId,deny:true}),undefined,'expired session cannot deny');
 x.db.sqlite.prepare('UPDATE device_sessions SET expires_at=?').run(NOW+1);
 assert.deepEqual(await x.service.decide({user:x.user,requestId:b.requestId,deny:true}),{status:'denied'});
 assert.equal((await x.service.status({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)})).status,'denied');
});
test('approve consumes a fresh request-bound passkey proof and writes typed lineage',async()=>{
 const x=await setup(),rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 b.number=await correctNumber(x,rk,b.requestId);
 const status=async()=>(await x.service.status({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)})).status;
 // a wrong number from the bound approver is terminal
 assert.deepEqual(await x.service.decide({user:x.user,requestId:b.requestId,number:wrong(b.number),proof:await passkeyProof(x,b.requestId)}),{status:'denied'});
 assert.equal(await status(),'denied');
 const b2=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 await x.service.scan({user:x.user,requestId:b2.requestId,rendezvous:b2.rendezvous});
 b2.number=await correctNumber(x,rk,b2.requestId);
 // forged signature, cross-request ceremony, replayed ceremony: all refused
 assert.equal(await x.service.decide({user:x.user,requestId:b2.requestId,number:b2.number,proof:await passkeyProof(x,b2.requestId,{invalidSignature:true})}),undefined);
 assert.equal(await x.service.decide({user:x.user,requestId:b2.requestId,number:b2.number,proof:await passkeyProof(x,b2.requestId,{action:APPROVE_ACTION('x'.repeat(12))})}),undefined);
 const replay=await passkeyProof(x,b2.requestId);
 assert.equal((await x.service.decide({user:x.user,requestId:b2.requestId,number:b2.number,proof:replay})).status,'approved');
 assert.equal(await x.service.decide({user:x.user,requestId:b2.requestId,number:b2.number,proof:replay}),undefined,'decided request never re-decides');
 const g=x.db.sqlite.prepare('SELECT * FROM phone_signin_delegations').get();
 assert.equal(g.approving_kind,'passkey');assert.equal(g.approving_credential_id,x.pass.credential.id);assert.equal(g.approving_key_id,null);assert.equal(g.generation,0);
});
test('device-key approve consumes the issued challenge once; desktop claim binds the request key as the renewal key',async()=>{
 const x=await setup(),rk=await requestKey(),verifier='v'.repeat(64);
 const b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge(verifier)});
 await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 b.number=await correctNumber(x,rk,b.requestId);
 const proof=await deviceKeyProof(x,b.requestId);
 assert.equal((await x.service.decide({user:x.user,requestId:b.requestId,number:b.number,proof})).status,'approved');
 assert.equal(x.db.sqlite.prepare('SELECT approving_kind k FROM phone_signin_delegations').get().k,'device-key');
 assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM durable_device_challenges WHERE consumed_at IS NULL').get().n,0,'challenge burned exactly once');
 const nonce='n'.repeat(16);
 const c=await x.service.claim({requestId:b.requestId,verifier,claimNonce:nonce,at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'desktop'});
 assert.equal(c.outcome,'claimed');assert.ok(c.access);assert.equal(c.refresh,undefined);
 const handles=()=>x.db.sqlite.prepare('SELECT count(*) n FROM device_access_handles WHERE device_id=?').get(c.deviceId).n;
 assert.equal(handles(),1);
 assert.equal(x.db.sqlite.prepare('SELECT public_key FROM native_keys WHERE device_id=?').get(c.deviceId).public_key.length>0,true,'request key bound as the native renewal key');
 // the identical retry settles the SAME sealed outcome without re-issuing
 const before=handles();
 const replay=await x.service.claim({requestId:b.requestId,verifier,claimNonce:nonce,at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'desktop'});
 assert.equal(replay.outcome,'existing');assert.equal(replay.grantState,'delivered');
 assert.equal(replay.deviceId,c.deviceId);assert.equal(replay.access,c.access);assert.equal(replay.accessExpiresAt,c.accessExpiresAt);
 assert.equal(handles(),before,'no second issuance');
});
test('web claim mints a browser exchange once; identical retry returns the identical sealed outcome; liveness revalidated at read',async()=>{
 const x=await setup(),rk=await requestKey(),verifier='v'.repeat(64),b=await approved(x,rk,verifier);
 const sig=at=>sign(rk.pair,'claim',b.requestId,at),nonce='n'.repeat(16);
 assert.equal(await x.service.claim({requestId:b.requestId,verifier:'w'.repeat(64),claimNonce:nonce,at:NOW,signature:await sig(NOW),kind:'web'}),undefined);
 const c=await x.service.claim({requestId:b.requestId,verifier,claimNonce:nonce,at:NOW,signature:await sig(NOW),kind:'web'});
 assert.equal(c.outcome,'claimed');assert.ok(c.exchange);assert.equal(c.access,undefined,'web claim never returns a raw access token');
 assert.equal(c.exchangeExpiresAt,b.expiresAt);
 const ds=x.db.sqlite.prepare('SELECT delegation_id,client_kind FROM device_sessions WHERE device_id=?').get(c.deviceId);
 assert.ok(ds.delegation_id&&ds.client_kind==='web','delegated web session persisted with its delegation');
 const row=x.db.sqlite.prepare('SELECT challenge,redirect_uri,expires_at FROM browser_exchanges WHERE device_id=?').get(c.deviceId);
 assert.equal(row.challenge,await pkceChallenge(verifier));assert.equal(row.redirect_uri,'https://otpanda.github.io/app/');
 const replay=await x.service.claim({requestId:b.requestId,verifier,claimNonce:nonce,at:NOW,signature:await sig(NOW),kind:'web'});
 assert.equal(replay.outcome,'existing');assert.equal(replay.grantState,'delivered');
 assert.deepEqual({deviceId:replay.deviceId,exchange:replay.exchange,exchangeExpiresAt:replay.exchangeExpiresAt,idleExpiresAt:replay.idleExpiresAt},{deviceId:c.deviceId,exchange:c.exchange,exchangeExpiresAt:c.exchangeExpiresAt,idleExpiresAt:c.idleExpiresAt},'retry returns the identical sealed outcome');
 assert.equal(await x.service.claim({requestId:b.requestId,verifier,claimNonce:nonce,at:NOW,signature:await sig(NOW),kind:'desktop'}),undefined,'retry with a different kind settles nothing');
 assert.equal(await x.service.claim({requestId:b.requestId,verifier,claimNonce:'m'.repeat(16),at:NOW,signature:await sig(NOW),kind:'web'}),undefined,'changed nonce refused without spending');
 // a delegated session never qualifies as an approver
 const rk2=await requestKey(),b2=await x.service.begin({requestKeyJwk:rk2.jwk,challenge:await pkceChallenge('q'.repeat(64))});
 assert.equal(await x.service.scan({user:{ownerId:'owner',deviceId:c.deviceId,generation:0},requestId:b2.requestId,rendezvous:b2.rendezvous}),undefined,'delegated session cannot bind');
 // a consumed exchange makes the stored grant unavailable at read
 x.db.sqlite.prepare('DELETE FROM browser_exchanges WHERE device_id=?').run(c.deviceId);
 assert.equal((await x.service.claim({requestId:b.requestId,verifier,claimNonce:nonce,at:NOW,signature:await sig(NOW),kind:'web'})).grantState,'unavailable');
 // revoking the session is also unavailable at read
 x.db.sqlite.prepare('UPDATE device_sessions SET revoked_at=1').run();
 assert.equal((await x.service.claim({requestId:b.requestId,verifier,claimNonce:nonce,at:NOW,signature:await sig(NOW),kind:'web'})).grantState,'unavailable');
});
test('android requester claims a native-profile session keyed by the request key',async()=>{
 const x=await setup(),rk=await requestKey(),verifier='v'.repeat(64),b=await approved(x,rk,verifier);
 const c=await x.service.claim({requestId:b.requestId,verifier,claimNonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'android'});
 assert.equal(c.outcome,'claimed');assert.equal(c.kind,'android');assert.ok(c.access);assert.equal(c.refresh,undefined);
 assert.equal(x.db.sqlite.prepare("SELECT count(*) n FROM device_sessions WHERE device_id=? AND client_kind='android'").get(c.deviceId).n,1);
 const replay=await x.service.claim({requestId:b.requestId,verifier,claimNonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'android'});
 assert.equal(replay.grantState,'delivered');assert.equal(replay.access,c.access);
 x.db.sqlite.prepare('DELETE FROM device_access_handles WHERE device_id=?').run(c.deviceId);
 assert.equal((await x.service.claim({requestId:b.requestId,verifier,claimNonce:'n'.repeat(16),at:NOW,signature:await sign(rk.pair,'claim',b.requestId,NOW),kind:'android'})).grantState,'unavailable','gone access handle is unavailable at read');
});
test('cleanup: expired requests removed; claimed delegations persist with the session; unclaimed delegations removed',async()=>{
 const x=await setup(),rk=await requestKey(),b=await approved(x,rk,'v'.repeat(64));
 assert.deepEqual(await x.service.cleanup(),[0,0]);
 const late=new PhoneSigninService(x.db,{clock:()=>NOW+REQUEST_TTL+1,cipher:await cipher(),passkeys:x.service.passkeys});
 assert.deepEqual(await late.cleanup(),[1,1],'expired approved-unclaimed request and its delegation are cleaned');
 const rk2=await requestKey(),b2=await approved(x,rk2,'q'.repeat(64));
 const c=await x.service.claim({requestId:b2.requestId,verifier:'q'.repeat(64),claimNonce:'n'.repeat(16),at:NOW,signature:await sign(rk2.pair,'claim',b2.requestId,NOW),kind:'web'});
 assert.ok(c.exchange);
 assert.deepEqual(await late.cleanup(),[1,0],'claimed request is cleaned; its delegation persists while the session lives');
});
test('expired request cannot be claimed and reports expired on the ticket',async()=>{
 const x=await setup(),rk=await requestKey(),b=await approved(x,rk,'v'.repeat(64));
 const late=new PhoneSigninService(x.db,{clock:()=>NOW+REQUEST_TTL,cipher:x.cipher,passkeys:x.service.passkeys});
 assert.equal(await late.claim({requestId:b.requestId,verifier:'v'.repeat(64),claimNonce:'n'.repeat(16),at:NOW+REQUEST_TTL,signature:await sign(rk.pair,'claim',b.requestId,NOW+REQUEST_TTL),kind:'web'}),undefined);
 assert.equal((await late.status({requestId:b.requestId,at:NOW+REQUEST_TTL,signature:await sign(rk.pair,'status',b.requestId,NOW+REQUEST_TTL)})).status,'expired');
});
test('challenge issuance: a real request-bound passkey ceremony only for the bound approver',async()=>{
 const x=await setup(),rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 assert.equal(await x.service.beginApproverProof({user:x.user,requestId:b.requestId}),undefined,'unbound request issues nothing');
 await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 const other=await x.sessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 assert.equal(await x.service.beginApproverProof({user:{ownerId:'owner',deviceId:other.deviceId,generation:0},requestId:b.requestId}),undefined,'a second device issues nothing');
 b.number=await correctNumber(x,rk,b.requestId);
 const c=await x.service.beginApproverProof({user:x.user,requestId:b.requestId});
 assert.equal(c.kind,'passkey');assert.ok(c.token&&c.options);
 x.ctr=(x.ctr??0)+1;
 const d=await x.service.decide({user:x.user,requestId:b.requestId,number:b.number,proof:{kind:'passkey',token:c.token,response:x.pass.assertion({expected:c.options.challenge,counter:x.ctr})}});
 assert.equal(d.status,'approved','the issued ceremony approves through the real verifier');
 assert.equal(await x.service.beginApproverProof({user:x.user,requestId:b.requestId}),undefined,'a decided request issues nothing');
});
test('challenge issuance: a caller-named enrolled durable key gets the device-key challenge and its signature approves',async()=>{
 const x=await setup();
 x.service.durableKeys=new DurableDeviceKeys(x.db,{clock:()=>NOW});
 const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',key.publicKey);delete jwk.key_ops;delete jwk.ext;
 const keyId='k-'+generateAccessToken().tokenId;
 x.db.sqlite.prepare('INSERT INTO durable_device_keys(key_id,owner_id,public_jwk,generation,created_at,public_key_digest) VALUES(?,?,?,?,?,?)').run(keyId,'owner',JSON.stringify(jwk),0,NOW,await hashText(jwk.x+jwk.y));
 const rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 b.number=await correctNumber(x,rk,b.requestId);
 const c=await x.service.beginApproverProof({user:x.user,requestId:b.requestId,keyId});
 assert.equal(c.kind,'device-key');assert.equal(c.challenge.keyId,keyId);assert.equal(c.challenge.actionDigest,await hashText(APPROVE_ACTION(b.requestId)));
 const signature=base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,deviceProofMessage(c.challenge))));
 const d=await x.service.decide({user:x.user,requestId:b.requestId,number:b.number,proof:{kind:'device-key',keyId,challenge:c.challenge,signature}});
 assert.equal(d.status,'approved','the issued challenge, signed by the enrolled key, approves');
});
test('challenge issuance: an unnamed enrolled key is never inferred; no credential and no key is failclosed',async()=>{
 const x=await setup();
 x.service.durableKeys=new DurableDeviceKeys(x.db,{clock:()=>NOW});
 const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const jwk=await crypto.subtle.exportKey('jwk',key.publicKey);delete jwk.key_ops;delete jwk.ext;
 x.db.sqlite.prepare('INSERT INTO durable_device_keys(key_id,owner_id,public_jwk,generation,created_at,public_key_digest) VALUES(?,?,?,?,?,?)').run('k-other','owner',JSON.stringify(jwk),0,NOW,await hashText(jwk.x+jwk.y));
 const rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 const c=await x.service.beginApproverProof({user:x.user,requestId:b.requestId});
 assert.equal(c.kind,'passkey','an account key the caller did not name is never inferred; the passkey path stays available');
 assert.equal(await x.service.beginApproverProof({user:x.user,requestId:b.requestId,keyId:'k-nope'}),undefined,'a named key that is not enrolled issues nothing');
 x.db.sqlite.prepare('UPDATE passkey_credentials SET revoked_at=1').run();
 assert.equal(await x.service.beginApproverProof({user:x.user,requestId:b.requestId}),undefined,'no enrolled key and no live passkey is failclosed');
});

test('pending discovery: bound approver sees content-free hints; unbound devices and decided requests are absent',async()=>{
 const x=await setup(),rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 assert.deepEqual(await x.service.pending({user:x.user}),{requests:[]},'nothing bound yet');
 const s=await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 const p=await x.service.pending({user:x.user});
 assert.equal(p.requests.length,1);
 const hint=p.requests[0];
 assert.equal(hint.requestId,b.requestId);assert.equal(hint.boundAt,NOW);assert.equal(hint.expiresAt,b.expiresAt);
 assert.deepEqual(Object.keys(hint).sort(),['boundAt','expiresAt','requestId'],'content-free: no number, no requester material, no account metadata');
 assert.ok(!s.choices.includes(hint.number)&&hint.number===undefined,'no number on the hub hint');
 const d2=await x.sessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 assert.deepEqual(await x.service.pending({user:{...x.user,deviceId:d2.deviceId}}),{requests:[]},'another device of the same owner sees nothing');
 insertOwner(x.db,'other');
 const otherSessions=new DeviceSessionService(x.db,{clock:()=>NOW});
 const od=await otherSessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'other',ownerId:'other',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 assert.deepEqual(await x.service.pending({user:{ownerId:'other',deviceId:od.deviceId,generation:0}}),{requests:[]},'another account sees nothing');
 b.number=(await x.service.answer({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)})).number;
 await x.service.decide({user:x.user,requestId:b.requestId,number:b.number,proof:await passkeyProof(x,b.requestId)});
 assert.deepEqual(await x.service.pending({user:x.user}),{requests:[]},'a decided request leaves the pending list');
});

test('wait ticket: signed mint for the pending requester only, bounded, content-free notify on bind and decide',async()=>{
 const events=[];
 const x=await setup();x.service.notify=async e=>events.push(e);
 const rk=await requestKey(),b=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 const mint=async(at=NOW)=>x.service.waitTicket({requestId:b.requestId,at,signature:await sign(rk.pair,'ticket',b.requestId,at)});
 // unsigned, wrong-purpose, future and foreign signatures mint nothing
 assert.equal(await x.service.waitTicket({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'status',b.requestId,NOW)}),undefined,'wrong purpose mints nothing');
 assert.equal(await x.service.waitTicket({requestId:b.requestId,at:NOW+1,signature:await sign(rk.pair,'ticket',b.requestId,NOW+1)}),undefined,'a future at is refused');
 assert.equal(await x.service.waitTicket({requestId:'x'.repeat(12),at:NOW,signature:await sign(rk.pair,'ticket','x'.repeat(12),NOW)}),undefined,'unknown request mints nothing');
 const t1=await mint();
 assert.ok(/^ps1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{43}$/.test(t1.ticket));
 assert.equal(t1.expiresAt,NOW+30000);assert.equal(t1.closeAt,Math.min(b.expiresAt,NOW+300000));assert.equal(t1.serverTime,NOW);
 assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM phone_signin_wait_tickets WHERE request_id=?').get(b.requestId).n,1);
 for(let i=0;i<3;i++)assert.ok(await mint(),'bounded outstanding tickets per request');
 assert.equal(await mint(),undefined,'the fifth outstanding ticket is refused');
 // bind and decision notify, content-free
 const s=await x.service.scan({user:x.user,requestId:b.requestId,rendezvous:b.rendezvous});
 assert.deepEqual(events,[{v:1,type:'bound',ownerId:'owner',requestId:b.requestId}]);
 b.number=(await x.service.answer({requestId:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)})).number;
 await x.service.decide({user:x.user,requestId:b.requestId,number:b.number,proof:await passkeyProof(x,b.requestId)});
 assert.deepEqual(events[1],{v:1,type:'decided',ownerId:'owner',requestId:b.requestId,status:'approved'});
 for(const e of events)assert.ok(!('number' in e)&&!('choices' in e)&&!('proof' in e),'notify never carries content');
 // a decided request mints no more tickets
 assert.equal(await mint(),undefined,'decided request mints nothing');
 // notify failure never fails the flow
 x.service.notify=async()=>{throw new Error('hub down');};
 const b2=await x.service.begin({requestKeyJwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 assert.equal((await x.service.scan({user:x.user,requestId:b2.requestId,rendezvous:b2.rendezvous})).status,'bound','bind survives a hub failure');
});
