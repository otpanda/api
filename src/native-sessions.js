// Native Android sessions, isolated. A native device is created only inside the one-use PKCE
// claim; the Keystore P-256 public key is bound there and nowhere else. There is no bearer
// refresh secret: renewal and logout are signed server nonces. Device ID alone is never authority.
import {protectionGuard} from './extra-verification.js';
import {SESSION_METHOD_JOIN as MJ,SESSION_METHOD_ACTIVE as MA,SESSION_METHOD_JOIN_DELEGATED as MJD,SESSION_METHOD_ACTIVE_DELEGATED as MAD} from './session-method.js';
import {generateAccessToken,parseAccessToken,digestSecret,digestToHex,base64urlDecode} from './tokens.js';
import {importRenewalKey} from './access-renewal.js';
import {pkceChallenge} from './browser-exchanges.js';
import {UNKNOWN_PLATFORM,platformStatement,platformStatements} from './platform-report.js';
import {grantStatement} from './seed-sync-signin.js';
export const NATIVE_REDIRECT='https://otpanda-api.abrahammurciano.workers.dev/app-return';
export const NATIVE_DOMAIN='otpanda-native-v1',NATIVE_ENDPOINTS=Object.freeze({renew:'POST /auth/native/renew',logout:'POST /auth/native/logout'});
const TTL=60_000,ACCESS=900_000,IDLE=30*24*60*60*1000,CHALLENGE_TTL=60_000,MAX_OUTSTANDING=8,MAX_EXCHANGES=8,MAX_ACCESS=64,MAX_DEVICES=50;
const CH=/^[A-Za-z0-9_-]{43}$/,SIG=/^[A-Za-z0-9_-]{86}$/,ID=/^[A-Za-z0-9_-]{12}$/;
// Message the device signs (nonce is the full opaque token string returned by challenge): UTF-8, LF separators, no trailing newline, expiry as the decimal integer the server returned.
export const EXTENSION_DOMAIN='otpanda-extension-v1',EXTENSION_ENDPOINTS=Object.freeze({renew:'POST /auth/extension/renew',logout:'POST /auth/extension/logout'});
// A profile fixes the device kind, the signed-message domain and the EXACT redirect URIs a code may be minted for. Redirects are compared with ===.
export const NATIVE_PROFILE=Object.freeze({kind:'android',domain:NATIVE_DOMAIN,endpoints:NATIVE_ENDPOINTS,redirects:Object.freeze([NATIVE_REDIRECT])});
export function extensionProfile(redirects){
 if(!Array.isArray(redirects)||!redirects.length||redirects.length>8)throw new TypeError('Exact extension redirect URIs required');
 for(const r of redirects){let u;try{u=new URL(r);}catch{throw new TypeError('Exact extension redirect URIs required');}
  if(u.protocol!=='https:'||u.username||u.password||u.port||u.search||u.hash||u.pathname!=='/'||u.href!==r||u.hostname.includes('*')||/^(otpanda-api|otpanda)\./.test(u.hostname))throw new TypeError('Exact extension redirect URIs required');}
 return Object.freeze({kind:'extension',domain:EXTENSION_DOMAIN,endpoints:EXTENSION_ENDPOINTS,redirects:Object.freeze([...new Set(redirects)])});
}
export const DESKTOP_DOMAIN='otpanda-desktop-v1',DESKTOP_ENDPOINTS=Object.freeze({renew:'POST /auth/desktop/renew',logout:'POST /auth/desktop/logout'});
// Desktop loopback redirect PATTERN (a code is minted for one ephemeral listener): literal 127.0.0.1 only (never a
// DNS name, ::1, 127.1 or 0x7f...: href===uri pins the literal form), ephemeral port 1024-65535 without leading
// zeros, exactly one /cb/<16-64 b64url> path segment, no query, fragment or userinfo. Code+state ride the QUERY.
export function desktopRedirect(uri){
 if(typeof uri!=='string')return false;let u;try{u=new URL(uri);}catch{return false;}
 const p=Number(u.port);
 return u.protocol==='http:'&&u.hostname==='127.0.0.1'&&!u.username&&!u.password&&!u.search&&!u.hash&&u.href===uri&&u.port===String(p)&&p>=1024&&p<=65535&&/^\/cb\/[A-Za-z0-9_-]{16,64}$/.test(u.pathname);
}
export const DESKTOP_PROFILE=Object.freeze({kind:'desktop',domain:DESKTOP_DOMAIN,endpoints:DESKTOP_ENDPOINTS,redirect:desktopRedirect});
export function nativeMessage({purpose,deviceId,nonce,expiresAt,profile=NATIVE_PROFILE}){
 return new TextEncoder().encode([profile.domain,profile.endpoints[purpose],deviceId,nonce,String(expiresAt)].join('\n'));
}
async function digest(token){const p=parseAccessToken(token);return p?{id:p.tokenId,hash:digestToHex(await digestSecret(p.secret))}:undefined;}
const ACTIVE=(n,kind)=>`d.revoked_at IS NULL AND d.created_at<=?${n} AND d.expires_at>?${n} AND ${MAD} AND s.generation=d.generation AND d.client_kind='${kind}'`;
// The offline-key grant is a convenience. It is written after the session exists, and any failure only means no grant: the sign-in never fails because of it.
async function writeGrant(grant){if(!grant)return false;try{return (await grant.statement.run()).meta.changes>=1;}catch{return false;}}
export class NativeSessionService{
 constructor(db,{clock=Date.now,profile=NATIVE_PROFILE,cipher=null,loadCipher=null}={}){if(!['android','extension','desktop'].includes(profile?.kind))throw new TypeError('Known session profile required');this.db=db;this.clock=clock;this.profile=profile;this.kind=profile.kind;this.cipher=cipher;this.loadCipher=loadCipher;this.redirectOk=profile.redirect??(u=>profile.redirects.includes(u));}
 async sealing(){return this.cipher??(this.loadCipher?await this.loadCipher().catch(()=>null):null);}
 now(){const n=this.clock();if(!Number.isSafeInteger(n)||n<0)throw new TypeError('Valid instant required');return n;}
 // Authority: an ACTIVE web device chosen by the HTTP boundary from its verified first-party cookie. The method,
 // owner and generation are copied from that device row, never from a request.
 async mint({sourceDeviceId,challenge,redirectUri}){
  if(typeof sourceDeviceId!=='string'||typeof challenge!=='string'||!CH.test(challenge)||!this.redirectOk(redirectUri))return undefined;
  const secret=generateAccessToken(),hash=digestToHex(await digestSecret(secret.secret)),now=this.now();
  const r=await this.db.prepare(`INSERT INTO native_exchanges (exchange_id,secret_digest,owner_id,credential_id,provider_identity_id,generation,challenge,redirect_uri,created_at,expires_at,client_kind,source_device_id) SELECT ?1,?2,d.owner_id,d.credential_id,d.provider_identity_id,d.generation,?4,?5,?3,?6,?8,CASE WHEN ?8 IN ('extension','desktop') THEN d.device_id END FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?7 AND d.revoked_at IS NULL AND d.created_at<=?3 AND d.expires_at>?3 AND ${MA} AND s.generation=d.generation AND d.client_kind='web' AND (d.credential_id IS NOT NULL OR NOT EXISTS(SELECT 1 FROM new_device_verification v WHERE v.owner_id=d.owner_id)) AND (SELECT count(*) FROM native_exchanges WHERE owner_id=d.owner_id AND expires_at>?3)<${MAX_EXCHANGES}`).bind(secret.tokenId,hash,now,challenge,redirectUri,now+TTL,sourceDeviceId,this.kind).run();
  if(r.meta.changes<1)return undefined;
  // Optional: carry this web device's live first-method grant so the exchange can hand the phone a fresh 120 s grant (never longer than the web grant).
  await this.db.prepare('UPDATE native_exchanges SET carried_web_grant_id=(SELECT g.grant_id FROM google_enrollment_grants g WHERE g.device_id=?2 AND g.owner_id=native_exchanges.owner_id AND g.consumed_at IS NULL AND g.expires_at>?3 ORDER BY g.created_at DESC LIMIT 1) WHERE exchange_id=?1').bind(secret.tokenId,sourceDeviceId,now).run().catch(()=>undefined);
  return {code:secret.token,expiresAt:now+TTL};
 }
 // The device, its key, its first access handle, the durable outcome receipt and the optional
 // enrollment-grant hand-off commit in ONE batch or not at all. The claim is in place
 // (claimed_at/claim_nonce), never consume-by-delete: a lost response is recovered by replaying the
 // IDENTICAL request, which settles from native_exchange_outcomes (positive exact-match proof only;
 // every mismatch is the same generic refusal). A wrong verifier or redirect never matches the
 // claim, so the code is not burned. The first valid claim binds whatever well-formed key it
 // carries; a replay must present that exact key.
 async exchange({code,verifier,redirectUri,renewalKey,platform=UNKNOWN_PLATFORM,enroll}){
  if(!this.redirectOk(redirectUri)||!await importRenewalKey(renewalKey))return undefined; // refused before the code is spent
  const c=await digest(code),challenge=await pkceChallenge(verifier);if(!c||!challenge)return undefined;
  const now=this.now(),replay=()=>this.exchangeOutcome({id:c.id,hash:c.hash,challenge,redirectUri,renewalKey});
  // Non-consuming pre-read: decides BEFORE anything is spent whether the carried-grant hand-off
  // needs the sealing cipher. No cipher with a carried grant fails here, never after the claim.
  const pre=await this.db.prepare('SELECT owner_id,generation,carried_web_grant_id,expires_at,(SELECT g.expires_at FROM google_enrollment_grants g WHERE g.grant_id=carried_web_grant_id) AS carried_expires FROM native_exchanges WHERE exchange_id=?1 AND secret_digest=?2 AND challenge=?3 AND redirect_uri=?4 AND created_at<=?5 AND expires_at>?5 AND client_kind=?6 AND claimed_at IS NULL').bind(c.id,c.hash,challenge,redirectUri,now,this.kind).first();
  if(!pre)return replay();
  const at=this.now();if(at<now||at>=pre.expires_at)return undefined;
  const dev=generateAccessToken().tokenId,access=generateAccessToken(),hash=digestToHex(await digestSecret(access.secret)),marker=crypto.randomUUID();
  const carried=typeof pre.carried_web_grant_id==='string'?pre.carried_web_grant_id:null;
  let grant=null,gh='',sealed=null,grantExpiry=null;
  if(carried){
   if(!await this.sealing())return undefined;
   grantExpiry=Math.min(typeof pre.carried_expires==='number'?pre.carried_expires:0,at+120000); // never longer than the web grant, never extended
   grant=generateAccessToken();gh=digestToHex(await digestSecret(grant.secret));
   if(grantExpiry>at)sealed=JSON.stringify(await (await this.sealing()).encrypt(grant.token,{ownerId:pre.owner_id,recordId:c.id,serviceId:'exchange-enrollment-grant-v1',receivedAt:at,expiresAt:grantExpiry}));
  }
  const methodOk=`EXISTS(SELECT 1 FROM account_security s WHERE s.owner_id=x.owner_id AND s.generation=x.generation) AND ((x.credential_id IS NOT NULL AND EXISTS(SELECT 1 FROM passkey_credentials p WHERE p.credential_id=x.credential_id AND p.owner_id=x.owner_id AND p.revoked_at IS NULL)) OR (x.provider_identity_id IS NOT NULL AND EXISTS(SELECT 1 FROM provider_identities g WHERE g.identity_id=x.provider_identity_id AND g.owner_id=x.owner_id AND g.revoked_at IS NULL)))`;
  // Offline-code key only (never an approver key): the same single-use 120 s grant the passkey and
  // Google-complete sign-ins mint, so a browser sign-in can set the device up for offline codes with
  // no extra prompt. Created before the batch and written after it, so it exists only once the
  // session row went in.
  const seedGrant=enroll?await grantStatement(this.db,{deviceId:dev,ownerId:pre.owner_id,generation:pre.generation,credentialId:null,enroll,now:at}).catch(()=>undefined):undefined;
  const stmts=[
   this.db.prepare('UPDATE native_exchanges SET claimed_at=?5,claim_nonce=?7 WHERE exchange_id=?1 AND secret_digest=?2 AND challenge=?3 AND redirect_uri=?4 AND created_at<=?5 AND expires_at>?5 AND client_kind=?6 AND claimed_at IS NULL').bind(c.id,c.hash,challenge,redirectUri,at,this.kind,marker),
   this.db.prepare(`INSERT INTO device_sessions (device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) SELECT ?1,x.owner_id,x.credential_id,x.provider_identity_id,x.generation,'${this.kind}',?2,?2,?3 FROM native_exchanges x WHERE x.exchange_id=?4 AND x.claim_nonce=?5 AND (SELECT count(*) FROM device_sessions WHERE owner_id=x.owner_id AND revoked_at IS NULL AND expires_at>?2)<${MAX_DEVICES} AND ${methodOk} AND (x.credential_id IS NOT NULL OR NOT EXISTS(SELECT 1 FROM new_device_verification v WHERE v.owner_id=x.owner_id)) AND (${this.kind==='android'?'x.source_device_id IS NULL OR ':''}EXISTS(SELECT 1 FROM device_sessions w WHERE w.device_id=x.source_device_id AND w.owner_id=x.owner_id AND w.client_kind='web' AND w.revoked_at IS NULL AND w.expires_at>?2 AND w.generation=x.generation))`).bind(dev,at,at+IDLE,c.id,marker),
   this.db.prepare('INSERT INTO native_keys (device_id,public_key,created_at) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?1)').bind(dev,renewalKey,at),
   this.db.prepare('INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS(SELECT 1 FROM native_keys WHERE device_id=?3)').bind(access.tokenId,hash,dev,at,at+ACCESS),
  ];
  let mintIndex=-1;
  if(carried){
   mintIndex=stmts.length+1;
   stmts.push(
    this.db.prepare('UPDATE google_enrollment_grants SET consumed_at=?1 WHERE grant_id=?2 AND owner_id=?3 AND consumed_at IS NULL AND expires_at>?1 AND EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?4 AND owner_id=?3 AND revoked_at IS NULL) AND EXISTS(SELECT 1 FROM native_exchanges x WHERE x.exchange_id=?5 AND x.claim_nonce=?6)').bind(at,carried,pre.owner_id,dev,c.id,marker),
    this.db.prepare('INSERT INTO google_enrollment_grants(grant_id,secret_digest,owner_id,device_id,generation,issuer,subject,created_at,expires_at) SELECT ?1,?2,w.owner_id,?3,w.generation,w.issuer,w.subject,?4,min(w.expires_at,?4+120000) FROM google_enrollment_grants w WHERE w.grant_id=?5 AND w.consumed_at=?4 AND w.generation=?6 AND EXISTS(SELECT 1 FROM native_exchanges x WHERE x.exchange_id=?7 AND x.claim_nonce=?8) AND changes()=1').bind(grant.tokenId,gh,dev,at,carried,pre.generation,c.id,marker));
  }
  stmts.push(
   this.db.prepare(`INSERT INTO native_exchange_outcomes(exchange_id,secret_digest,challenge,redirect_uri,renewal_key,device_id,client_kind,owner_id,grant_state,grant_id,grant_sealed,grant_expires_at,created_at,expires_at) SELECT x.exchange_id,x.secret_digest,x.challenge,x.redirect_uri,?1,?2,?3,x.owner_id,CASE WHEN ?4=0 THEN 'none' WHEN EXISTS(SELECT 1 FROM google_enrollment_grants ng WHERE ng.grant_id=?5 AND ng.device_id=?2) THEN 'delivered' ELSE 'unavailable' END,?13,?6,?7,?8,?9 FROM native_exchanges x WHERE x.exchange_id=?10 AND x.claim_nonce=?11 AND EXISTS(SELECT 1 FROM device_access_handles h WHERE h.handle_id=?12)`).bind(renewalKey,dev,this.kind,carried?1:0,grant?grant.tokenId:'',sealed,grantExpiry,at,at+IDLE,c.id,marker,access.tokenId,grant?grant.tokenId:null),
   this.db.prepare('INSERT INTO tx_assert SELECT CASE WHEN EXISTS(SELECT 1 FROM native_exchanges x WHERE x.exchange_id=?1 AND x.claim_nonce=?2) AND EXISTS(SELECT 1 FROM device_access_handles WHERE handle_id=?3) AND EXISTS(SELECT 1 FROM native_exchange_outcomes WHERE exchange_id=?1 AND device_id=?4) THEN 1 ELSE 0 END').bind(c.id,marker,access.tokenId,dev));
  // Insert-or-ignore first: extension and desktop sessions have no trigger-created row (0088 covers Android only).
  stmts.push(...platformStatements(this.db,dev,platform));
  let results;try{results=await this.db.batch(stmts);}catch{return replay();} // assert rollback or the UNIQUE(exchange_id) backstop: this attempt committed nothing
  const delivered=!!carried&&results[mintIndex].meta.changes>=1;
  const out={deviceId:dev,access:access.token,accessExpiresAt:at+ACCESS,idleExpiresAt:at+IDLE,grantState:!carried?'none':delivered?'delivered':'unavailable'};
  if(delivered){out.enrollGrant=grant.token;out.enrollGrantExpiresAt=grantExpiry;}
  if(await writeGrant(seedGrant)){out.seedEnrollGrant=seedGrant.token;out.seedEnrollGrantExpiresAt=seedGrant.expiresAt;}
  return out;
 }
 // Positive exact-match replay settlement: the identical tuple (code digest, PKCE challenge,
 // redirect, the key the first claim bound, client kind) inside the recovery window returns the
 // durable outcome. Any mismatch is the same generic refusal as an unknown code; nothing is
 // written, no device or handle is minted. A delivered grant is returned from its sealed envelope
 // only while the GRANT (never extended past its real expiry) is still live; afterwards the state
 // is 'unavailable' while the device outcome stays positive.
 async exchangeOutcome({id,hash,challenge,redirectUri,renewalKey}){
  const now=this.now();
  const row=await this.db.prepare('SELECT device_id,owner_id,grant_state,grant_id,grant_sealed,grant_expires_at,created_at FROM native_exchange_outcomes WHERE exchange_id=?1 AND secret_digest=?2 AND challenge=?3 AND redirect_uri=?4 AND renewal_key=?5 AND client_kind=?6 AND expires_at>?7').bind(id,hash,challenge,redirectUri,renewalKey,this.kind,now).first();
  if(!row)return undefined;
  const out={deviceId:row.device_id,outcome:'existing',grantState:row.grant_state};
  if(row.grant_state==='delivered'){
   // Never disclose a grant that is no longer live: unconsumed, unexpired, current generation,
   // unrevoked device. Any change since the commit reports 'unavailable', never the secret.
   // The same validity contract every session reader uses: live unconsumed grant, unexpired
   // unrevoked device at the grant's generation, current security generation, active backing
   // method (MJ/MA), exact owner, device and client kind. Any drift: 'unavailable', never the token.
   const live=row.grant_id&&row.grant_sealed&&row.grant_expires_at>now?await this.db.prepare(`SELECT 1 AS x FROM google_enrollment_grants ge JOIN device_sessions d ON d.device_id=ge.device_id ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE ge.grant_id=?1 AND ge.device_id=?2 AND d.owner_id=ge.owner_id AND ge.consumed_at IS NULL AND ge.created_at<=?3 AND ge.expires_at>?3 AND d.revoked_at IS NULL AND d.created_at<=?3 AND d.expires_at>?3 AND d.generation=ge.generation AND s.generation=ge.generation AND d.client_kind=?4 AND ${MA}`).bind(row.grant_id,row.device_id,now,this.kind).first():null;
   const cipher=live?await this.sealing():null;
   if(live&&cipher){
    try{out.enrollGrant=await cipher.decrypt(JSON.parse(row.grant_sealed),{ownerId:row.owner_id,recordId:id,serviceId:'exchange-enrollment-grant-v1',receivedAt:row.created_at,expiresAt:row.grant_expires_at});out.enrollGrantExpiresAt=row.grant_expires_at;}catch{out.grantState='unavailable';delete out.enrollGrant;}
   }else out.grantState='unavailable';
  }
  return out;
 }
 // Provider (Google) native device. The identity link, generation and "extra verification" gate are re-checked inside the write;
 // a protected owner (new_device_verification) is refused so the browser flow, which can verify, must be used.
 // recognition: {id,digest} presented by this install (same recognized_browsers row web uses). newRecognition: {id,digest} to record in the same batch.
 async issueProvider({ownerId,generation,issuer,subject,renewalKey,recognition,newRecognition,strong=false,pending,platform=UNKNOWN_PLATFORM,enroll}){
  if(this.kind!=='android'||!await importRenewalKey(renewalKey)||typeof ownerId!=='string'||!Number.isSafeInteger(generation)||typeof issuer!=='string'||typeof subject!=='string')return undefined;
  const at=this.now(),dev=generateAccessToken().tokenId,access=generateAccessToken(),hash=digestToHex(await digestSecret(access.secret));
  const link=`(SELECT g.identity_id FROM provider_identities g WHERE g.issuer=?7 AND g.subject=?8 AND g.owner_id=?2 AND g.revoked_at IS NULL)`;
  // Offline-code key only (never an approver key): the grant exists only if the session row above went in, i.e. only after the extra-verification gate.
  const grant=enroll?await grantStatement(this.db,{deviceId:dev,ownerId,generation,credentialId:null,enroll,now:at}).catch(()=>undefined):undefined;
  const results=await this.db.batch([
   this.db.prepare(`INSERT INTO device_sessions (device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) SELECT ?1,?2,NULL,${link},?4,'${this.kind}',?5,?5,?6 WHERE ${link} IS NOT NULL AND EXISTS(SELECT 1 FROM account_security s WHERE s.owner_id=?2 AND s.generation=?4) AND (SELECT count(*) FROM device_sessions WHERE owner_id=?2 AND revoked_at IS NULL AND expires_at>?5)<${MAX_DEVICES} AND (${strong===true?'1=1 OR ':''}${protectionGuard({owner:'?2',gen:'?4',link,recId:'?9',recDigest:'?10',pendId:'?11',pendDigest:'?12',challenge:'?13',binding:'?14',now:'?5'})})`).bind(dev,ownerId,null,generation,at,at+IDLE,issuer,subject,recognition?.id??'',recognition?.digest??'',pending?.id??'',pending?.digest??'',pending?.challenge??'',pending?.binding??''),
   this.db.prepare('INSERT INTO native_keys (device_id,public_key,created_at) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?1)').bind(dev,renewalKey,at),
   this.db.prepare('INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS(SELECT 1 FROM native_keys WHERE device_id=?3)').bind(access.tokenId,hash,dev,at,at+ACCESS),
   this.db.prepare('INSERT INTO recognized_browsers (recognition_id,secret_digest,owner_id,provider_identity_id,generation,created_at) SELECT ?1,?2,d.owner_id,NULL,d.generation,?4 FROM device_sessions d WHERE length(?1)>0 AND d.device_id=?3 AND EXISTS(SELECT 1 FROM device_access_handles WHERE device_id=?3)').bind(newRecognition?.id??'',newRecognition?.digest??'',dev,at),
   this.db.prepare('UPDATE pending_logins SET consumed_at=?2 WHERE pending_id=?1 AND secret_digest=?3 AND consumed_at IS NULL AND approved_at IS NOT NULL AND EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?4)').bind(pending?.id??'',at,pending?.digest??'',dev),
   platformStatement(this.db,dev,ownerId,platform),
  ]);
  if(results[2].meta.changes<1)return undefined;
  const seed=await writeGrant(grant);
  return {deviceId:dev,access:access.token,accessExpiresAt:at+ACCESS,idleExpiresAt:at+IDLE,recorded:!!newRecognition&&results[3].meta.changes>=1,...(seed?{seedEnrollGrant:grant.token,seedEnrollGrantExpiresAt:grant.expiresAt}:{})};
 }
 // Passkey native device: proof comes from a just-verified discoverable assertion (<=120 s). Credential, generation and device cap are
 // re-checked inside the write. A passkey is itself a strong method, so the extra-verification gate does not apply.
 async issuePasskey({proof,renewalKey,recognition,platform=UNKNOWN_PLATFORM,enroll}){
  if(this.kind!=='android'||!await importRenewalKey(renewalKey)||!proof||proof.purpose!=='authenticate'||typeof proof.ownerId!=='string'||typeof proof.credentialId!=='string'||!Number.isSafeInteger(proof.generation)||!Number.isSafeInteger(proof.verifiedAt))return undefined;
  const at=this.now();if(proof.verifiedAt>at||at-proof.verifiedAt>=120_000)return undefined;
  // Account-level recognition: a passkey sign-in is itself a fresh strong
  // authentication, so every issuance remembers the install unless it already
  // holds a valid account-level token.
  const parsedRec=typeof recognition==='string'?parseAccessToken(recognition):undefined;
  const recog=parsedRec?{id:parsedRec.tokenId,digest:digestToHex(await digestSecret(parsedRec.secret))}:undefined;
  const valid=recog?await this.db.prepare('SELECT 1 x FROM recognized_browsers r WHERE r.recognition_id=?1 AND r.secret_digest=?2 AND r.owner_id=?3 AND r.generation=?4 AND r.revoked_at IS NULL AND r.provider_identity_id IS NULL').bind(recog.id,recog.digest,proof.ownerId,proof.generation).first():null;
  const fresh=valid?undefined:generateAccessToken(),freshDigest=fresh?digestToHex(await digestSecret(fresh.secret)):undefined;
  const dev=generateAccessToken().tokenId,access=generateAccessToken(),hash=digestToHex(await digestSecret(access.secret));
  const grant=enroll?await grantStatement(this.db,{deviceId:dev,ownerId:proof.ownerId,generation:proof.generation,credentialId:proof.credentialId,enroll,now:at}).catch(()=>undefined):undefined;
  const results=await this.db.batch([
   this.db.prepare(`INSERT INTO device_sessions (device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) SELECT ?1,?2,?3,NULL,?4,'${this.kind}',?5,?5,?6 WHERE EXISTS(SELECT 1 FROM passkey_credentials p WHERE p.credential_id=?3 AND p.owner_id=?2 AND p.revoked_at IS NULL) AND EXISTS(SELECT 1 FROM account_security s WHERE s.owner_id=?2 AND s.generation=?4) AND (SELECT count(*) FROM device_sessions WHERE owner_id=?2 AND revoked_at IS NULL AND expires_at>?5)<${MAX_DEVICES}`).bind(dev,proof.ownerId,proof.credentialId,proof.generation,at,at+IDLE),
   this.db.prepare('INSERT INTO native_keys (device_id,public_key,created_at) SELECT ?1,?2,?3 WHERE EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?1)').bind(dev,renewalKey,at),
   this.db.prepare('INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS(SELECT 1 FROM native_keys WHERE device_id=?3)').bind(access.tokenId,hash,dev,at,at+ACCESS),
   this.db.prepare('INSERT INTO recognized_browsers (recognition_id,secret_digest,owner_id,provider_identity_id,generation,created_at) SELECT ?1,?2,?3,NULL,?4,?5 WHERE length(?1)>0 AND EXISTS(SELECT 1 FROM device_access_handles WHERE device_id=?6)').bind(fresh?.tokenId??'',freshDigest??'',proof.ownerId,proof.generation,at,dev),
   platformStatement(this.db,dev,proof.ownerId,platform),
  ]);
  if(results[2].meta.changes<1)return undefined;
  const seed=await writeGrant(grant);
  return {deviceId:dev,access:access.token,accessExpiresAt:at+ACCESS,idleExpiresAt:at+IDLE,...(fresh&&results[3].meta.changes>=1?{recognition:fresh.token}:{}),...(seed?{seedEnrollGrant:grant.token,seedEnrollGrantExpiresAt:grant.expiresAt}:{})};
 }
 // Oracle-free: the response shape is identical whether or not the device exists. A row is stored only for an active native device
 // and only under the outstanding cap. The nonce alone grants nothing; it must be signed with the bound key.
 async challenge({deviceId,purpose}){
  const secret=generateAccessToken(),hash=digestToHex(await digestSecret(secret.secret)),now=this.now(),expiresAt=now+CHALLENGE_TTL;
  const out={deviceId:typeof deviceId==='string'?deviceId:'',nonce:secret.token,expiresAt};
  if(!['renew','logout'].includes(purpose)||typeof deviceId!=='string'||!ID.test(deviceId))return out;
  await this.db.prepare(`INSERT INTO native_challenges (challenge_id,secret_digest,device_id,purpose,created_at,expires_at) SELECT ?1,?2,d.device_id,?4,?3,?5 FROM device_sessions d ${MJD} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?6 AND ${ACTIVE(3,this.kind)} AND (SELECT count(*) FROM native_challenges WHERE device_id=d.device_id AND used_at IS NULL AND expires_at>?3)<${MAX_OUTSTANDING}`).bind(secret.tokenId,hash,now,purpose,expiresAt,deviceId).run();
  return out;
 }
 // Shared by renew and logout. Verify first (a bad signature spends nothing), then spend the nonce atomically with the effect.
 async verified({deviceId,nonce,expiresAt,signature,purpose}){
  if(typeof deviceId!=='string'||!ID.test(deviceId)||typeof signature!=='string'||!SIG.test(signature)||!Number.isSafeInteger(expiresAt))return undefined;
  const n=await digest(nonce);if(!n)return undefined;const now=this.now();
  const row=await this.db.prepare(`SELECT k.public_key FROM native_challenges c JOIN device_sessions d ON d.device_id=c.device_id ${MJD} JOIN account_security s ON s.owner_id=d.owner_id JOIN native_keys k ON k.device_id=d.device_id WHERE c.challenge_id=?1 AND c.secret_digest=?2 AND c.device_id=?4 AND c.purpose=?5 AND c.used_at IS NULL AND c.expires_at=?6 AND c.created_at<=?3 AND c.expires_at>?3 AND ${ACTIVE(3,this.kind)}`).bind(n.id,n.hash,now,deviceId,purpose,expiresAt).first();
  if(!row)return undefined;
  const key=await importRenewalKey(row.public_key);if(!key)return undefined;
  let ok=false;try{ok=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,base64urlDecode(signature,64),nativeMessage({purpose,deviceId,nonce,expiresAt,profile:this.profile}));}catch{}
  return ok?{nonceId:n.id,hash:n.hash}:undefined;
 }
 async renew({deviceId,nonce,expiresAt,signature}){
  const v=await this.verified({deviceId,nonce,expiresAt,signature,purpose:'renew'});if(!v)return {status:'denied'};
  const access=generateAccessToken(),hash=digestToHex(await digestSecret(access.secret)),at=this.now();
  const guard=`EXISTS(SELECT 1 FROM device_sessions d ${MJD} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?3 AND ${ACTIVE(4,this.kind)})`;
  const results=await this.db.batch([
   // Single winner: only an unused, unexpired nonce of this device and purpose under current guards.
   this.db.prepare(`UPDATE native_challenges SET used_at=?4,receipt=?5 WHERE challenge_id=?1 AND secret_digest=?2 AND device_id=?3 AND purpose='renew' AND used_at IS NULL AND expires_at>?4 AND ${guard}`).bind(v.nonceId,v.hash,deviceId,at,access.tokenId),
   this.db.prepare(`INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS(SELECT 1 FROM native_challenges WHERE challenge_id=?6 AND receipt=?1) AND (SELECT count(*) FROM device_access_handles WHERE device_id=?3 AND expires_at>?4)<${MAX_ACCESS} AND ${guard}`).bind(access.tokenId,hash,deviceId,at,at+ACCESS,v.nonceId),
   this.db.prepare('UPDATE device_sessions SET last_used_at=?1,expires_at=max(expires_at,?2) WHERE device_id=?3 AND EXISTS(SELECT 1 FROM device_access_handles WHERE handle_id=?4)').bind(at,at+IDLE,deviceId,access.tokenId),
  ]);
  if(results[1].meta.changes<1)return {status:results[0].meta.changes>=1?'denied':'replayed'};
  return {status:'renewed',access:access.token,accessExpiresAt:at+ACCESS,idleExpiresAt:at+IDLE};
 }
 // Signed logout. Access-bearer logout is logoutAccess. Revokes only this device.
 async logout({deviceId,nonce,expiresAt,signature}){
  const v=await this.verified({deviceId,nonce,expiresAt,signature,purpose:'logout'});
  if(!v)return this.logoutReceipt({deviceId,nonce,expiresAt,signature});
  const at=this.now(),receipt=generateAccessToken().tokenId;
  let r;
  try{r=await this.db.batch([
   this.db.prepare("UPDATE native_challenges SET used_at=?3,receipt=?5 WHERE challenge_id=?1 AND secret_digest=?2 AND purpose='logout' AND used_at IS NULL AND expires_at>?3 AND device_id=?4").bind(v.nonceId,v.hash,at,deviceId,receipt),
   this.db.prepare(`UPDATE device_sessions SET revoked_at=?1 WHERE device_id=?2 AND client_kind='${this.kind}' AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM native_challenges WHERE challenge_id=?3 AND receipt=?4)`).bind(at,deviceId,v.nonceId,receipt),
   // Durable exact-request receipt in the SAME batch, bound to the completed
   // operation: it commits only when THIS batch's revocation did (d.revoked_at is
   // the exact stamp this batch wrote). A concurrent DISTINCT challenge whose
   // spend wins the race but whose revoke loses it writes NO receipt — one
   // completed logout operation per device, never two — and settles via
   // logoutReceipt like any replay.
   this.db.prepare(`INSERT INTO native_logout_receipts(challenge_id,secret_digest,device_id,public_key,expires_at,used_at,owner_id) SELECT c.challenge_id,c.secret_digest,c.device_id,k.public_key,c.expires_at,c.used_at,d.owner_id FROM native_challenges c JOIN native_keys k ON k.device_id=c.device_id JOIN device_sessions d ON d.device_id=c.device_id WHERE c.challenge_id=?1 AND c.receipt=?2 AND d.revoked_at=?3`).bind(v.nonceId,receipt,at),
  ]);}catch{
   // UNIQUE(device_id) backstop fired: a concurrent distinct operation completed
   // this device's logout with a same-stamp revoked_at. The batch rolled back, so
   // this operation completed nothing and settles only via the winner's receipt.
   return this.logoutReceipt({deviceId,nonce,expiresAt,signature});
  }
  return r[2].meta.changes>=1?true:this.logoutReceipt({deviceId,nonce,expiresAt,signature});
 }
 // Idempotent revocation receipt: the IDENTICAL authorized request (same challenge,
 // device, expiry and a signature that re-verifies against the key stored with the
 // receipt) settles true even after the 60s challenge TTL and after cleanup reclaims
 // the challenge and device rows, so a lost 204 is journal-settling. No active/expiry
 // predicates and no existence disclosure: unknown, unspent, renew-purpose, other-device
 // and bad-signature requests all return the same false.
 async logoutReceipt({deviceId,nonce,expiresAt,signature}){
  if(typeof deviceId!=='string'||!ID.test(deviceId)||typeof signature!=='string'||!SIG.test(signature)||!Number.isSafeInteger(expiresAt))return false;
  const n=await digest(nonce);if(!n)return false;
  const row=await this.db.prepare('SELECT public_key FROM native_logout_receipts WHERE challenge_id=?1 AND secret_digest=?2 AND device_id=?3 AND expires_at=?4').bind(n.id,n.hash,deviceId,expiresAt).first();
  if(!row)return false;
  const key=await importRenewalKey(row.public_key);if(!key)return false;
  let ok=false;try{ok=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,base64urlDecode(signature,64),nativeMessage({purpose:'logout',deviceId,nonce,expiresAt,profile:this.profile}));}catch{}
  return ok;
 }
 async logoutAccess({deviceId}){const r=await this.db.prepare(`UPDATE device_sessions SET revoked_at=?1 WHERE device_id=?2 AND client_kind='${this.kind}' AND revoked_at IS NULL`).bind(this.now(),deviceId).run();return r.meta.changes>=1;}
 async cleanup({limit=100}={}){
  if(!Number.isSafeInteger(limit)||limit<1||limit>500)throw new TypeError('Bounded cleanup required');const now=this.now();
  const r=await this.db.batch([
   this.db.prepare('DELETE FROM native_exchanges WHERE exchange_id IN (SELECT exchange_id FROM native_exchanges WHERE expires_at<=?1 ORDER BY expires_at LIMIT ?2)').bind(now,limit),
   this.db.prepare('DELETE FROM native_challenges WHERE challenge_id IN (SELECT challenge_id FROM native_challenges WHERE expires_at<=?1 ORDER BY expires_at LIMIT ?2)').bind(now,limit),
   this.db.prepare('DELETE FROM native_exchange_outcomes WHERE exchange_id IN (SELECT exchange_id FROM native_exchange_outcomes WHERE expires_at<=?1 ORDER BY expires_at LIMIT ?2)').bind(now,limit),
  ]);return r.map(x=>x.meta.changes);
 }
}
