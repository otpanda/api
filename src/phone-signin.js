// Phone-approved sign-in delegation. Inactive until mounted by the worker.
//
// begin: the requester generates a P-256 request key pair and a PKCE verifier
// client-side; the server stores state only (public JWK, PKCE challenge). NO
// number exists at begin: the correct number is generated at attach and reaches
// only the requester channel (answer, request-key signature required), while
// the shuffled 3-choice set reaches only the approver channel (scan response).
// status/answer are read-only and require a fresh request-key signature, so an
// observer holding only request_id cannot watch state or read the number.
//
// scan: the typed QR carries a single-use rendezvous token. The FIRST live
// direct session presenting it binds the request to that owner+device and the
// token dies in the same guarded write: the public request id alone authorizes
// nothing, a second device or another account can never take the request over,
// and an unbound request refuses every decision.
//
// decide: only the bound approver device, holding a live NONDELEGATING two-arm
// session at the current generation, can deny or approve. Deny needs no fresh
// proof (it is the user's rejection). Approve needs the matching number and a
// fresh request-bound strong proof VERIFIED AND CONSUMED HERE: a passkey
// step-up ceremony bound to this request, or a durable device-key step-up
// challenge bound to this request; the approving credential/key lineage is
// rechecked in the guarded write. Any other attempt changes 0 rows.
//
// claim: request-key signature + PKCE verifier + client operation nonce. The
// first valid claim mints the delegated session (existing per-kind lifetime:
// IDLE/ACCESS from device-sessions), its handles or native key, and the durable
// receipt in one batch. An identical retry (same nonce, key and verifier)
// settles from the stored sealed grant with expiry/revocation revalidated at
// read; a changed nonce or verifier is refused without spending anything.
import {generateAccessToken,parseAccessToken,digestSecret,digestToHex,base64urlEncode,base64urlDecode} from './tokens.js';
import {hashText} from './sessions.js';
import {SESSION_METHOD_JOIN as MJ,SESSION_METHOD_ACTIVE as MA,SESSION_METHOD_JOIN_DELEGATED as MJD,SESSION_METHOD_ACTIVE_DELEGATED as MAD,delegationLineageActive} from './session-method.js';
import {importDevicePublicKey,verifyDeviceKeyProof} from './device-key-proof.js';
import {pkceChallenge} from './browser-exchanges.js';
import {UNKNOWN_PLATFORM,platformStatements} from './platform-report.js';
export const WAIT_TICKET_TTL=30_000,WAIT_SOCKET_MAX=300_000,MAX_WAIT_TICKETS=4;
export const REQUEST_TTL=600_000,IDLE=30*24*60*60*1000,ACCESS=900_000,EXCHANGE_TTL=60_000,SIG_WINDOW=120_000,PROOF_TTL=120_000,MAX_UNBOUND=128,MAX_BOUND_PER_OWNER=8,MAX_DEVICES=50,WEB_CALLBACK='https://otpanda.github.io/app/';
export const APPROVE_ACTION=id=>`phone-signin:approve:${id}`;
const ID=/^[A-Za-z0-9_-]{12}$/,NONCE=/^[A-Za-z0-9_-]{16,64}$/,CH=/^[A-Za-z0-9_-]{43}$/,SIG=/^[A-Za-z0-9_-]{86}$/,NUMBER=/^[0-9]{6}$/;
const KINDS=new Set(['web','desktop','android']);
const sealContext=(requestId,receivedAt,expiresAt)=>({ownerId:'phone-signin',recordId:requestId,serviceId:'phone-signin-grant-v1',receivedAt,expiresAt});
const numberContext=(requestId,receivedAt,expiresAt)=>({ownerId:'phone-signin',recordId:requestId,serviceId:'phone-signin-number-v1',receivedAt,expiresAt});
const message=(purpose,requestId,at)=>new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,requestId,at]));
const jwkToRenewalKey=j=>{const x=base64urlDecode(j.x,32),y=base64urlDecode(j.y,32);return x&&y?base64urlEncode(Uint8Array.from([4,...x,...y])):undefined;};
export class PhoneSigninService{
 constructor(db,{clock=Date.now,cipher=null,loadCipher=null,passkeys=null,durableKeys=null,notify=null}={}){this.db=db;this.clock=clock;this.cipher=cipher;this.loadCipher=loadCipher;this.passkeys=passkeys;this.durableKeys=durableKeys;this.notify=typeof notify==='function'?notify:null;}
 // Content-free invalidation for the approver account hub and the requester
 // wait socket. Never carries numbers, decisions or requester material; a
 // listener only learns 'something changed' and refetches through the signed
 // or bearer routes. A failed notify never fails the flow it reports.
 async #notify(event){if(!this.notify)return;try{await this.notify(event);}catch{}}
 async sealing(){return this.cipher??(this.loadCipher?await this.loadCipher().catch(()=>null):null);}
 now(){const n=this.clock();if(!Number.isSafeInteger(n)||n<0)throw new TypeError('Valid instant required');return n;}
 async #verifyRequester({jwk,purpose,requestId,at,signature,now}){
  try{
   if(!Number.isSafeInteger(at)||at>now||now-at>SIG_WINDOW||typeof signature!=='string'||!SIG.test(signature))return false;
   const bytes=base64urlDecode(signature,64);
   if(!bytes||base64urlEncode(Uint8Array.from(bytes))!==signature)return false;
   return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},await importDevicePublicKey(JSON.parse(jwk)),Uint8Array.from(bytes),message(purpose,requestId,at));
  }catch{return false;}
 }
 async begin({requestKeyJwk,challenge,instant=false}){
  try{await importDevicePublicKey(requestKeyJwk);}catch{return undefined;}
  if(typeof challenge!=='string'||!CH.test(challenge))return undefined;
  const now=this.now(),requestId=generateAccessToken().tokenId,rendezvous=generateAccessToken();
  const r=await this.db.prepare(`INSERT INTO phone_signin_requests(request_id,request_key_jwk,pkce_challenge,rendezvous_digest,status,created_at,expires_at,instant) SELECT ?1,?2,?3,?4,'pending',?5,?6,?7 WHERE (SELECT count(*) FROM phone_signin_requests WHERE status='pending' AND bound_owner_id IS NULL AND expires_at>?5)<${MAX_UNBOUND}`).bind(requestId,JSON.stringify(requestKeyJwk),challenge,digestToHex(await digestSecret(rendezvous.secret)),now,now+REQUEST_TTL,instant===true?1:0).run();
  return r.meta.changes===1?{requestId,rendezvous:rendezvous.token,expiresAt:now+REQUEST_TTL,serverNow:now}:undefined;
 }
 // Read-only ticket state for the requester: request-key possession required,
 // no number and no grant material on this route, ever.
 async status({requestId,at,signature}){
  if(typeof requestId!=='string'||!ID.test(requestId))return undefined;
  const now=this.now();
  const row=await this.db.prepare('SELECT status,expires_at,request_key_jwk,instant FROM phone_signin_requests WHERE request_id=?1').bind(requestId).first();
  if(!row||!(await this.#verifyRequester({jwk:row.request_key_jwk,purpose:'status',requestId,at,signature,now})))return undefined;
  return {status:row.status!=='denied'&&row.expires_at<=now?'expired':row.status,expiresAt:row.expires_at,instant:row.instant===1};
 }
 // Seamless resume of the shown number after a requester reload: only the
 // request-key holder, only while the request is pending AND attached (the
 // correct number exists only from attach; before that there is nothing to
 // recover on this channel).
 async answer({requestId,at,signature}){
  if(typeof requestId!=='string'||!ID.test(requestId))return undefined;
  const now=this.now(),cipher=await this.sealing();if(!cipher)return undefined;
  const row=await this.db.prepare('SELECT status,created_at,expires_at,sealed_number,request_key_jwk FROM phone_signin_requests WHERE request_id=?1').bind(requestId).first();
  if(!row||row.status!=='pending'||row.expires_at<=now||row.sealed_number===null)return undefined;
  if(!await this.#verifyRequester({jwk:row.request_key_jwk,purpose:'answer',requestId,at,signature,now}))return undefined;
  try{return {number:await cipher.decrypt(JSON.parse(row.sealed_number),numberContext(requestId,row.created_at,row.expires_at)),expiresAt:row.expires_at};}catch{return undefined;}
 }
 // Requester wait-socket ticket: minted like status/answer (fresh request-key
// signature, pending unexpired request only, bounded outstanding per request).
// The ticket redeems exactly once at the wait upgrade and the socket dies at
// close_at (the request deadline, capped): no polling, and an observer holding
// only request_id cannot mint, watch or ride the channel.
async waitTicket({requestId,at,signature}){
 if(typeof requestId!=='string'||!ID.test(requestId))return undefined;
 const now=this.now();
 const row=await this.db.prepare('SELECT status,expires_at,request_key_jwk FROM phone_signin_requests WHERE request_id=?1').bind(requestId).first();
 if(!row||row.status!=='pending'||row.expires_at<=now)return undefined;
 if(!await this.#verifyRequester({jwk:row.request_key_jwk,purpose:'ticket',requestId,at,signature,now}))return undefined;
 const id=base64urlEncode(crypto.getRandomValues(new Uint8Array(12))),secret=base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
 const expiresAt=now+WAIT_TICKET_TTL,closeAt=Math.min(row.expires_at,now+WAIT_SOCKET_MAX);
 const secretDigest=digestToHex(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(secret))));
 const r=await this.db.prepare(`INSERT INTO phone_signin_wait_tickets(ticket_id,secret_digest,request_id,created_at,expires_at,close_at) SELECT ?1,?2,?3,?4,?5,?6 WHERE EXISTS(SELECT 1 FROM phone_signin_requests q WHERE q.request_id=?3 AND q.status='pending' AND q.expires_at>?4) AND (SELECT count(*) FROM phone_signin_wait_tickets t WHERE t.request_id=?3 AND t.expires_at>?4)<${MAX_WAIT_TICKETS}`).bind(id,secretDigest,requestId,now,expiresAt,closeAt).run();
 return r.meta.changes===1?{ticket:`ps1.${id}.${secret}`,expiresAt,closeAt,serverTime:now}:undefined;
}
// Fresh request-bound approver proof issuance, for the bound approver device
 // only, behind the SAME gate as decide(): bound to this owner+device, pending,
 // unexpired, live nondelegating approver session at the current generation.
 // Device-key path ONLY when the caller names its own locally enrolled keyId
 // (the server never infers this phone holds an account key: another device's
 // enrolled key would burn a challenge the caller cannot sign); the named key
 // must be a live enrolled key of this owner at the current generation or the
 // issuance refuses. Without keyId, a fresh request-bound passkey step-up
 // ceremony is issued when the owner has a live credential; otherwise
 // failclosed (first-method setup is a separate path, never this route).
 async presentation({user,requestId}){
  if(!user||typeof user.ownerId!=='string'||typeof user.deviceId!=='string'||!Number.isSafeInteger(user.generation)||typeof requestId!=='string'||!ID.test(requestId))return undefined;
  const now=this.now();
  const row=await this.db.prepare(`SELECT created_at,expires_at,sealed_choices FROM phone_signin_requests b WHERE b.request_id=?1 AND b.status='pending' AND b.expires_at>?3 AND b.bound_owner_id=?5 AND b.bound_device_id=?4 AND b.bound_at IS NOT NULL AND b.bound_at<=?3 AND ${this.#approverGuard()}`).bind(requestId,0,now,user.deviceId,user.ownerId,user.generation).first();
  if(!row||!row.sealed_choices)return undefined;
  const cipher=await this.sealing();if(!cipher)return undefined;
  let choices;try{choices=JSON.parse(await cipher.decrypt(JSON.parse(row.sealed_choices),{...numberContext(requestId,row.created_at,row.expires_at),serviceId:'phone-signin-choices-v1'}));}catch{return undefined;}
  if(!Array.isArray(choices)||choices.length!==3||new Set(choices).size!==3||choices.some(v=>typeof v!=='string'||!NUMBER.test(v)))return undefined;
  // Always return the same set. Changing decoys would reveal the correct
  // number by intersecting repeated presentations.
  return {choices,expiresAt:row.expires_at};
 }
 async beginApproverProof({user,requestId,keyId}){
  if(!user||typeof user.ownerId!=='string'||typeof user.deviceId!=='string'||!Number.isSafeInteger(user.generation))return undefined;
  if(typeof requestId!=='string'||!ID.test(requestId))return undefined;
  if(keyId!==undefined&&(typeof keyId!=='string'||keyId.length>128))return undefined;
  const now=this.now();
  const gate=await this.db.prepare(`SELECT 1 AS x FROM phone_signin_requests b WHERE b.request_id=?1 AND b.status='pending' AND b.expires_at>?3 AND b.bound_owner_id=?5 AND b.bound_device_id=?4 AND b.bound_at IS NOT NULL AND b.bound_at<=?3 AND ${this.#approverGuard()}`).bind(requestId,0,now,user.deviceId,user.ownerId,user.generation).first();
  if(!gate)return undefined;
  const actionDigest=await hashText(APPROVE_ACTION(requestId));
  if(keyId!==undefined){
   const key=this.durableKeys?await this.db.prepare('SELECT k.key_id FROM durable_device_keys k JOIN account_security s ON s.owner_id=k.owner_id WHERE k.owner_id=?1 AND k.revoked_at IS NULL AND k.generation=?2 AND s.generation=?2 AND k.key_id=?3').bind(user.ownerId,user.generation,keyId).first():null;
   if(!key)return undefined; // a named key that is not a live enrolled key of this owner never issues
   const c=await this.durableKeys.beginProof({keyId:key.key_id,purpose:'step-up',actionDigest,browserBinding:APPROVE_ACTION(requestId),owner:user.ownerId});
   return c?{kind:'device-key',token:c.token,challenge:c.challenge}:undefined;
  }
  if(!this.passkeys)return undefined;
  const cred=await this.db.prepare('SELECT 1 AS x FROM passkey_credentials a JOIN account_security s ON s.owner_id=a.owner_id WHERE a.owner_id=?1 AND a.revoked_at IS NULL AND s.generation=?2 LIMIT 1').bind(user.ownerId,user.generation).first();
  if(!cred)return undefined;
  const c=await this.passkeys.begin({purpose:'step-up',ownerId:user.ownerId,binding:requestId,action:APPROVE_ACTION(requestId)});
  return c?{kind:'passkey',token:c.token,options:c.options}:undefined;
 }
 // The bound approver session guard: exact device, owner and generation, live
 // unexpired session, NONDELEGATING two-arm method (a delegated session never
 // qualifies an approver), current security generation.
 #approverGuard(){return `EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?4 AND d.owner_id=?5 AND d.generation=?6 AND d.revoked_at IS NULL AND d.created_at<=?3 AND d.expires_at>?3 AND ${MA} AND s.generation=d.generation)`;}
 // One-time approver binding: the first live direct session to open the
 // request binds it to that owner+device and consumes the rendezvous in the
 // same guarded write. The attach generates the number game: three distinct
 // server numbers, the correct one digest-stored and sealed for the requester
 // channel, the shuffled choice set returned ONLY to this approver. A wrong or
 // spent token changes 0 rows.
 // True for an instant-QR request, false for a legacy number request, undefined when unknown.
 async requestMode({requestId}){
  if(typeof requestId!=='string'||!ID.test(requestId))return undefined;
  const r=await this.db.prepare('SELECT instant FROM phone_signin_requests WHERE request_id=?1').bind(requestId).first();
  return r?r.instant===1:undefined;
 }
 async scan({user,requestId,rendezvous}){
  if(!user||typeof user.ownerId!=='string'||typeof user.deviceId!=='string'||!Number.isSafeInteger(user.generation))return undefined;
  if(typeof requestId!=='string'||!ID.test(requestId)||typeof rendezvous!=='string')return undefined;
  const parsed=parseAccessToken(rendezvous);if(!parsed)return undefined;
  const now=this.now(),cipher=await this.sealing();if(!cipher)return undefined;
  const row=await this.db.prepare('SELECT created_at,expires_at FROM phone_signin_requests WHERE request_id=?1').bind(requestId).first();
  if(!row||row.expires_at<=now)return undefined;
  const picks=new Set();while(picks.size<3)picks.add(String(crypto.getRandomValues(new Uint32Array(1))[0]%1000000).padStart(6,'0'));
  const choices=[...picks],correct=choices[crypto.getRandomValues(new Uint32Array(1))[0]%3];
  for(let i=choices.length-1;i>0;i--){const j=crypto.getRandomValues(new Uint32Array(1))[0]%(i+1);[choices[i],choices[j]]=[choices[j],choices[i]];}
  const sealed=JSON.stringify(await cipher.encrypt(correct,numberContext(requestId,row.created_at,row.expires_at)));
  const sealedChoices=JSON.stringify(await cipher.encrypt(JSON.stringify(choices),{...numberContext(requestId,row.created_at,row.expires_at),serviceId:'phone-signin-choices-v1'}));
  const r=await this.db.prepare(`UPDATE phone_signin_requests SET bound_owner_id=?2,bound_device_id=?3,bound_at=?4,rendezvous_digest=NULL,number_digest=?7,sealed_number=?8,sealed_choices=?9 WHERE request_id=?1 AND instant=0 AND status='pending' AND expires_at>?4 AND rendezvous_digest=?6 AND bound_owner_id IS NULL AND (SELECT count(*) FROM phone_signin_requests q WHERE q.bound_owner_id=?2 AND q.status='pending' AND q.expires_at>?4)<${MAX_BOUND_PER_OWNER} AND EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?3 AND d.owner_id=?2 AND d.generation=?5 AND d.revoked_at IS NULL AND d.created_at<=?4 AND d.expires_at>?4 AND ${MA} AND s.generation=d.generation)`).bind(requestId,user.ownerId,user.deviceId,now,user.generation,digestToHex(await digestSecret(parsed.secret)),await hashText(correct),sealed,sealedChoices).run();
  if(r.meta.changes!==1)return undefined;
  await this.#notify({v:1,type:'bound',ownerId:user.ownerId,requestId});
  return {status:'bound',choices};
 }
 // INSTANT QR sign-in. The signed-in approver scanning the requester's QR IS the approval:
 // no number and no second proof. One guarded batch binds the request, approves it and
 // writes the typed lineage (the approver's own verified passkey or provider lineage) or changes nothing.
 // Same approver gate as scan/decide: a live, direct (non-delegated) session at the current
 // generation, so a phone-delegated session can never approve another sign-in. The rendezvous
 // digest is consumed in the same write (single use, replay changes 0 rows). Approval cannot be
 // undone by the requester, and the child lives and dies by that underlying method (not by the scanning device's logout), and
 // with any generation bump (sign out everywhere).
 async scanApprove({user,requestId,rendezvous}){
  if(!user||typeof user.ownerId!=='string'||typeof user.deviceId!=='string'||!Number.isSafeInteger(user.generation))return undefined;
  if(typeof requestId!=='string'||!ID.test(requestId)||typeof rendezvous!=='string')return undefined;
  const parsed=parseAccessToken(rendezvous);if(!parsed)return undefined;
  const now=this.now(),delegationId=generateAccessToken().tokenId,digest=digestToHex(await digestSecret(parsed.secret));
  let results;
  try{
   results=await this.db.batch([
    this.db.prepare(`UPDATE phone_signin_requests SET status='approved',bound_owner_id=?2,bound_device_id=?3,bound_at=?4,approver_device_id=?3,decided_at=?4,rendezvous_digest=NULL WHERE request_id=?1 AND instant=1 AND status='pending' AND expires_at>?4 AND rendezvous_digest=?6 AND bound_owner_id IS NULL AND EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?3 AND d.owner_id=?2 AND d.generation=?5 AND d.revoked_at IS NULL AND d.created_at<=?4 AND d.expires_at>?4 AND ${MA} AND s.generation=d.generation)`).bind(requestId,user.ownerId,user.deviceId,now,user.generation,digest),
    this.db.prepare(`INSERT INTO phone_signin_delegations(delegation_id,request_id,owner_id,generation,approving_kind,approving_credential_id,approving_identity_id,created_at) SELECT ?2,?1,?3,?4,CASE WHEN d.credential_id IS NOT NULL THEN 'passkey' ELSE 'provider' END,d.credential_id,d.provider_identity_id,?6 FROM device_sessions d ${MJ} WHERE d.device_id=?5 AND d.owner_id=?3 AND d.generation=?4 AND d.revoked_at IS NULL AND ${MA} AND ((d.credential_id IS NULL)<>(d.provider_identity_id IS NULL)) AND EXISTS(SELECT 1 FROM phone_signin_requests r WHERE r.request_id=?1 AND r.status='approved' AND r.decided_at=?6 AND r.approver_device_id=?5 AND r.bound_owner_id=?3 AND r.number_digest IS NULL AND r.instant=1)`).bind(requestId,delegationId,user.ownerId,user.generation,user.deviceId,now),
    this.db.prepare(`INSERT INTO tx_assert SELECT CASE WHEN EXISTS(SELECT 1 FROM phone_signin_requests r WHERE r.request_id=?1 AND r.status='approved' AND r.decided_at=?2) AND EXISTS(SELECT 1 FROM phone_signin_delegations g WHERE g.request_id=?1 AND g.delegation_id=?3) THEN 1 ELSE 0 END`).bind(requestId,now,delegationId),
   ]);
  }catch{return undefined;}
  if(results[1].meta.changes!==1)return undefined;
  await this.#notify({v:1,type:'decided',ownerId:user.ownerId,requestId,status:'approved'});
  return {status:'approved',delegationId};
 }
 // Bound-approver pending discovery, content-free: the request ids this
 // approver device has bound and not yet decided, with their deadlines only.
 // No numbers, no requester key material, no account metadata; the hub hint
 // renders "a sign-in is waiting" from this alone.
 async pending({user}){
  if(!user||typeof user.ownerId!=='string'||typeof user.deviceId!=='string'||!Number.isSafeInteger(user.generation))return undefined;
  const now=this.now();
  const rows=await this.db.prepare(`SELECT b.request_id,b.bound_at,b.expires_at FROM phone_signin_requests b WHERE b.bound_owner_id=?1 AND b.bound_device_id=?2 AND b.status='pending' AND b.expires_at>?3 AND ${this.#approverGuard()} ORDER BY b.bound_at,b.request_id LIMIT 8`).bind(user.ownerId,user.deviceId,now,user.deviceId,user.ownerId,user.generation).all();
  return {requests:(rows?.results??[]).map(r=>({requestId:r.request_id,boundAt:r.bound_at,expiresAt:r.expires_at}))};
 }
 async decide({user,requestId,number,proof,deny=false}){
  if(!user||typeof user.ownerId!=='string'||typeof user.deviceId!=='string'||!Number.isSafeInteger(user.generation))return undefined;
  if(typeof requestId!=='string'||!ID.test(requestId))return undefined;
  const now=this.now(),guard=this.#approverGuard();
  // The request must already be bound by scan() to THIS owner+device.
  const bound=`EXISTS(SELECT 1 FROM phone_signin_requests b WHERE b.request_id=?1 AND b.bound_owner_id=?5 AND b.bound_device_id=?4 AND b.bound_at IS NOT NULL AND b.bound_at<=?3)`;
  if(deny===true){
   // Early deny is the user's rejection: bound approver only, no proof needed.
   const r=await this.db.prepare(`UPDATE phone_signin_requests SET status='denied',approver_device_id=?4,decided_at=?3 WHERE request_id=?1 AND status='pending' AND expires_at>?3 AND ${bound} AND ${guard}`).bind(requestId,0,now,user.deviceId,user.ownerId,user.generation).run();
   if(r.meta.changes!==1)return undefined;
   await this.#notify({v:1,type:'decided',ownerId:user.ownerId,requestId,status:'denied'});
   return {status:'denied'};
  }
  if(typeof number!=='string'||!NUMBER.test(number))return undefined; // malformed: no state change
  const numberDigest=await hashText(number);
  const match=await this.db.prepare('SELECT 1 AS x FROM phone_signin_requests WHERE request_id=?1 AND number_digest=?2').bind(requestId,numberDigest).first();
  if(!match){
   // A wrong number from the bound approver is terminal for the request; a
   // wrong number from anyone else changes nothing (no third-party deny).
   const r=await this.db.prepare(`UPDATE phone_signin_requests SET status='denied',approver_device_id=?4,decided_at=?3 WHERE request_id=?1 AND status='pending' AND expires_at>?3 AND ${bound} AND ${guard}`).bind(requestId,0,now,user.deviceId,user.ownerId,user.generation).run();
   if(r.meta.changes!==1)return undefined;
   await this.#notify({v:1,type:'decided',ownerId:user.ownerId,requestId,status:'denied'});
   return {status:'denied'};
  }
  if(!proof||typeof proof!=='object')return undefined;
  const actionDigest=await hashText(APPROVE_ACTION(requestId));
  // Approve needs a fresh request-bound strong proof VERIFIED AND CONSUMED
  // HERE, never client-asserted fields: passkey step-up ceremony or durable
  // device-key step-up challenge, both bound to this exact request.
  const kind=proof.kind;
  let approvingCredentialId=null,approvingKeyId=null;
  if(kind==='passkey'){
   if(!this.passkeys)return undefined;
   const v=await this.passkeys.finishAuthentication({token:proof.token,binding:requestId,response:proof.response,ownerId:user.ownerId,action:APPROVE_ACTION(requestId)}).catch(()=>null);
   // Freshness is judged at the instant AFTER verification returns: the
   // ceremony's verifiedAt is stamped inside finishAuthentication, so comparing
   // against an earlier `now` would reject every inline verification.
   const checked=this.now();
   if(!v||v.purpose!=='step-up'||v.ownerId!==user.ownerId||v.generation!==user.generation||v.actionDigest!==actionDigest||!Number.isSafeInteger(v.verifiedAt)||v.verifiedAt>checked||checked-v.verifiedAt>=PROOF_TTL)return undefined;
   approvingCredentialId=v.credentialId;
  }else if(kind==='device-key'){
   const c=proof.challenge;
   if(typeof proof.keyId!=='string'||!c||typeof c.challenge!=='string'||typeof proof.signature!=='string')return undefined;
   if(c.purpose!=='step-up'||c.ownerId!==user.ownerId||c.keyId!==proof.keyId||c.generation!==user.generation||c.actionDigest!==actionDigest)return undefined;
   const key=await this.db.prepare(`SELECT k.public_jwk FROM durable_device_keys k JOIN account_security s ON s.owner_id=k.owner_id WHERE k.key_id=?1 AND k.owner_id=?2 AND k.revoked_at IS NULL AND k.generation=?3 AND s.generation=?3`).bind(proof.keyId,user.ownerId,user.generation).first();
   if(!key)return undefined;
   // One-use: the issued step-up challenge bound to THIS request is consumed
   // first; a failed signature burns it, so a retry needs a fresh challenge.
   const spent=await this.db.prepare(`UPDATE durable_device_challenges SET consumed_at=?3 WHERE challenge_id IN (SELECT challenge_id FROM durable_device_challenges WHERE key_id=?1 AND owner_id=?2 AND challenge=?4 AND purpose='step-up' AND action_digest=?5 AND consumed_at IS NULL AND expires_at>?3 LIMIT 1) RETURNING challenge_id,expires_at`).bind(proof.keyId,user.ownerId,now,c.challenge,actionDigest).first();
   if(!spent)return undefined;
   if(!await verifyDeviceKeyProof({jwk:JSON.parse(key.public_jwk),challenge:{purpose:'step-up',ownerId:user.ownerId,keyId:proof.keyId,generation:user.generation,challenge:c.challenge,actionDigest,expiresAt:spent.expires_at},signature:proof.signature,now}))return undefined;
   approvingKeyId=proof.keyId;
  }else return undefined;
  const delegationId=generateAccessToken().tokenId;
  let results;
  try{
   results=await this.db.batch([
    this.db.prepare(`UPDATE phone_signin_requests SET status='approved',approver_device_id=?4,decided_at=?3 WHERE request_id=?1 AND status='pending' AND expires_at>?3 AND number_digest=?2 AND ${bound} AND ${guard}`).bind(requestId,numberDigest,now,user.deviceId,user.ownerId,user.generation),
    this.db.prepare(`INSERT INTO phone_signin_delegations(delegation_id,request_id,owner_id,generation,approving_kind,approving_credential_id,approving_key_id,created_at) SELECT ?2,?1,?3,?4,?5,?6,?7,?8 WHERE EXISTS(SELECT 1 FROM phone_signin_requests r WHERE r.request_id=?1 AND r.status='approved' AND r.decided_at=?8 AND r.approver_device_id=?9) AND (?5='passkey' AND EXISTS(SELECT 1 FROM passkey_credentials a JOIN account_security s ON s.owner_id=a.owner_id WHERE a.credential_id=?6 AND a.owner_id=?3 AND a.revoked_at IS NULL AND s.generation=?4) OR ?5='device-key' AND EXISTS(SELECT 1 FROM durable_device_keys k JOIN account_security s2 ON s2.owner_id=k.owner_id WHERE k.key_id=?7 AND k.owner_id=?3 AND k.revoked_at IS NULL AND k.generation=?4 AND s2.generation=?4))`).bind(requestId,delegationId,user.ownerId,user.generation,kind,approvingCredentialId,approvingKeyId,now,user.deviceId),
    this.db.prepare(`INSERT INTO tx_assert SELECT CASE WHEN EXISTS(SELECT 1 FROM phone_signin_requests r WHERE r.request_id=?1 AND r.status='approved' AND r.decided_at=?2) AND EXISTS(SELECT 1 FROM phone_signin_delegations g WHERE g.request_id=?1 AND g.delegation_id=?3) THEN 1 ELSE 0 END`).bind(requestId,now,delegationId),
   ]);
  }catch{return undefined;} // the approval and its typed lineage commit together or not at all
  if(results[1].meta.changes!==1)return undefined;
  await this.#notify({v:1,type:'decided',ownerId:user.ownerId,requestId,status:'approved'});
  return {status:'approved',delegationId};
 }
 async claim({requestId,verifier,claimNonce,at,signature,kind,platform=UNKNOWN_PLATFORM}){
  if(!KINDS.has(kind)||typeof requestId!=='string'||!ID.test(requestId)||typeof claimNonce!=='string'||!NONCE.test(claimNonce))return undefined;
  const challenge=await pkceChallenge(verifier);if(!challenge)return undefined;
  const now=this.now();
  const row=await this.db.prepare('SELECT status,created_at,expires_at,request_key_jwk,pkce_challenge,claim_nonce,claimed_at,sealed_grant FROM phone_signin_requests WHERE request_id=?1').bind(requestId).first();
  if(!row||!(await this.#verifyRequester({jwk:row.request_key_jwk,purpose:'claim',requestId,at,signature,now})))return undefined;
  if(row.pkce_challenge!==challenge)return undefined; // a wrong verifier never spends or settles the claim
  if(row.claimed_at!==null)return row.claim_nonce===claimNonce?this.#claimOutcome(requestId,row,now,kind):undefined;
  if(row.status!=='approved'||row.expires_at<=now)return undefined;
  const cipher=await this.sealing();if(!cipher)return undefined; // a grant that cannot be sealed fails before the claim is spent
  const dev=generateAccessToken().tokenId;
  // The COMPLETE outcome is sealed at first claim so an identical retry (same
  // operation nonce, key and verifier) settles the SAME material at read.
  // Web claims deliver a one-use browser exchange for the EXISTING first-party
  // bootstrap (never a cross-site cookie or a raw access token in a fragment);
  // native claims deliver the access token directly with the request key bound
  // as the native renewal key.
  const outcome={deviceId:dev,idleExpiresAt:now+IDLE,kind};
  let access=null,ah=null,exchange=null;
  if(kind==='web'){
   exchange=generateAccessToken();
   outcome.exchange=exchange.token;outcome.exchangeExpiresAt=row.expires_at;
  }else{
   access=generateAccessToken();ah=digestToHex(await digestSecret(access.secret));
   outcome.access=access.token;outcome.accessExpiresAt=now+ACCESS;
  }
  const envelope=JSON.stringify(await cipher.encrypt(JSON.stringify(outcome),sealContext(requestId,now,row.expires_at)));
  const stmts=[
   this.db.prepare(`UPDATE phone_signin_requests SET claim_nonce=?3,claimed_at=?2,sealed_grant=?4 WHERE request_id=?1 AND status='approved' AND claimed_at IS NULL AND expires_at>?2`).bind(requestId,now,claimNonce,envelope),
   this.db.prepare(`INSERT INTO device_sessions (device_id,owner_id,delegation_id,generation,client_kind,created_at,last_used_at,expires_at) SELECT ?2,g.owner_id,g.delegation_id,g.generation,?5,?3,?3,?4 FROM phone_signin_delegations g JOIN account_security s ON s.owner_id=g.owner_id WHERE g.request_id=?1 AND g.revoked_at IS NULL AND s.generation=g.generation AND ${delegationLineageActive('g')} AND (SELECT count(*) FROM device_sessions WHERE owner_id=g.owner_id AND revoked_at IS NULL AND expires_at>?3)<${MAX_DEVICES} AND EXISTS(SELECT 1 FROM phone_signin_requests r WHERE r.request_id=?1 AND r.claim_nonce=?6)`).bind(requestId,dev,now,now+IDLE,kind,claimNonce),
  ];
  // The platform report rides in the session batch; the sign-in works the same without it (an older client).
  stmts.push(...platformStatements(this.db,dev,platform));
  if(exchange)stmts.push(
   this.db.prepare('INSERT INTO browser_exchanges (exchange_id,secret_digest,device_id,challenge,redirect_uri,created_at,expires_at) SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?3)').bind(exchange.tokenId,digestToHex(await digestSecret(exchange.secret)),dev,row.pkce_challenge,WEB_CALLBACK,now,row.expires_at));
  else stmts.push(
   this.db.prepare('INSERT INTO native_keys (device_id,public_key,created_at) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?1)').bind(dev,jwkToRenewalKey(JSON.parse(row.request_key_jwk)),now),
   this.db.prepare('INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS(SELECT 1 FROM native_keys WHERE device_id=?3)').bind(access.tokenId,ah,dev,now,now+ACCESS));
  const anchor=exchange?'EXISTS(SELECT 1 FROM browser_exchanges x WHERE x.exchange_id=?4)':'EXISTS(SELECT 1 FROM device_access_handles h WHERE h.handle_id=?4)';
  stmts.push(this.db.prepare('INSERT INTO tx_assert SELECT CASE WHEN EXISTS(SELECT 1 FROM phone_signin_requests r WHERE r.request_id=?1 AND r.claim_nonce=?2 AND r.claimed_at=?3) AND '+anchor+' THEN 1 ELSE 0 END').bind(requestId,claimNonce,now,exchange?exchange.tokenId:access.tokenId));
  let results;try{results=await this.db.batch(stmts);}catch{return undefined;}
  if(results[stmts.length-2].meta.changes<1)return undefined;
  return {outcome:'claimed',...outcome};
 }
 // Positive exact-match replay settlement, mirroring native_exchange_outcomes:
 // the identical retry (same operation nonce, key and verifier, checked by the
 // caller) recovers the SAME sealed outcome within the request window. Expiry,
 // revocation, generation and the unused refresh handle are revalidated at
 // read; any drift reports 'unavailable', never stale material.
 async #claimOutcome(requestId,row,now,kind){
  if(row.expires_at<=now)return undefined;
  const cipher=await this.sealing();if(!cipher)return {outcome:'existing',grantState:'unavailable'};
  // The stored outcome settles the identical retry byte-for-byte. Session,
  // delegation, generation, the requested kind, and the unexpired access
  // handle or unconsumed exchange row are revalidated at read; any drift
  // reports 'unavailable', never stale or partial material.
  const session=await this.db.prepare(`SELECT d.device_id,d.client_kind FROM device_sessions d ${MJD} JOIN account_security s ON s.owner_id=d.owner_id JOIN phone_signin_delegations dg ON dg.delegation_id=d.delegation_id WHERE dg.request_id=?1 AND dg.revoked_at IS NULL AND d.revoked_at IS NULL AND d.created_at<=?2 AND d.expires_at>?2 AND s.generation=d.generation AND ${MAD}`).bind(requestId,now).first();
  if(!session)return {outcome:'existing',grantState:'unavailable'};
  let outcome;try{outcome=JSON.parse(await cipher.decrypt(JSON.parse(row.sealed_grant),sealContext(requestId,row.claimed_at,row.expires_at)));}catch{return {outcome:'existing',grantState:'unavailable'};}
  if(!outcome||outcome.deviceId!==session.device_id||outcome.kind!==session.client_kind)return {outcome:'existing',grantState:'unavailable'};
  if(kind!==outcome.kind)return undefined; // a retry never settles a different client kind
  if(outcome.kind==='web'){
   const ex=parseAccessToken(outcome.exchange);
   const live=ex?await this.db.prepare('SELECT 1 AS x FROM browser_exchanges WHERE exchange_id=?1 AND expires_at>?2').bind(ex.tokenId,now).first():null;
   if(!live)return {outcome:'existing',grantState:'unavailable'}; // consumed or expired exchange
  }else{
   const ac=parseAccessToken(outcome.access);
   const live=ac?await this.db.prepare('SELECT 1 AS x FROM device_access_handles WHERE handle_id=?1 AND expires_at>?2').bind(ac.tokenId,now).first():null;
   if(!live)return {outcome:'existing',grantState:'unavailable'}; // expired or rotated access handle
  }
  return {outcome:'existing',grantState:'delivered',...outcome};
 }
 // Stage-branched bounded cleanup: request rows keyed by their single deadline
 // (pending decision window = settled claim window = expires_at), deterministic
 // order; delegation rows keyed by creation once no session references them
 // (a referenced delegation is FK-protected and lives exactly as long as the
 // delegated session it backs).
 async cleanup({limit=100}={}){
  if(!Number.isSafeInteger(limit)||limit<1||limit>500)throw new TypeError('Bounded cleanup required');
  const now=this.now();
  // Never-redeemed sweep. Provable from the DURABLE marker, never from missing rows: the marker is set in the
  // same transaction that consumes the exchange code, so marker IS NULL once no live exchange can exist means
  // the browser never obtained a session chain. A request is decided before its delegation exists and a claim
  // must precede request expiry, so past created_at+REQUEST_TTL+EXCHANGE_TTL no exchange can still be live.
  // One atomic UPDATE (revoke, not delete); redeem needs an unrevoked session and a live exchange, so redeem
  // and sweep cannot both win. Revoked rows are deleted by the identity cleanup; the delegation frees after.
  const r=await this.db.batch([
   this.db.prepare(`UPDATE device_sessions SET revoked_at=?1 WHERE device_id IN (SELECT d.device_id FROM device_sessions d JOIN phone_signin_delegations g ON g.delegation_id=d.delegation_id WHERE d.client_kind='web' AND d.revoked_at IS NULL AND g.exchange_redeemed_at IS NULL AND g.created_at<=?3 AND NOT EXISTS(SELECT 1 FROM browser_exchanges x WHERE x.device_id=d.device_id AND x.expires_at>?1) AND NOT EXISTS(SELECT 1 FROM phone_exchange_outcomes o WHERE o.device_id=d.device_id) ORDER BY g.created_at,d.device_id LIMIT ?2)`).bind(now,limit,now-REQUEST_TTL-EXCHANGE_TTL),
   this.db.prepare('DELETE FROM phone_signin_requests WHERE request_id IN (SELECT request_id FROM phone_signin_requests WHERE expires_at<=?1 ORDER BY expires_at,request_id LIMIT ?2)').bind(now,limit),
   this.db.prepare('DELETE FROM phone_signin_delegations WHERE delegation_id IN (SELECT g.delegation_id FROM phone_signin_delegations g WHERE NOT EXISTS(SELECT 1 FROM device_sessions d WHERE d.delegation_id=g.delegation_id) AND g.created_at<=?1 ORDER BY g.created_at,g.delegation_id LIMIT ?2)').bind(now-REQUEST_TTL,limit),
  ]);
  // The sweep's own change count is not returned: D1 counts trigger writes (realtime outbox hints) in meta.changes.
  return r.slice(1).map(x=>x.meta.changes);
 }
}
