// Native Google sign-in (Android Credential Manager, google flavor only). Fails closed: with no configured
// audience nothing verifies. Policy is the existing Google account policy: this path completes ONLY the
// simple cases (an already linked identity, or a brand new account) and only when the owner has no
// "extra verification on new devices" protection. Every other case returns browser_required and creates nothing.
import {generateAccessToken,parseAccessToken,digestSecret,digestToHex} from './tokens.js';
import {googleDisplayName,googleEmailEvidence} from './account-identity.js';
import {GoogleAccountService} from './google-account.js';
import {importRenewalKey} from './access-renewal.js';
import {FirstPasskeyEnrollment} from './first-passkey-enrollment.js';
import {hashText} from './sessions.js';
import {ExtraVerification,ACTION} from './extra-verification.js';
const RECOVERY_WINDOW=10*60_000;
const ISS=new Set(['https://accounts.google.com','accounts.google.com']),NONCE_TTL=300_000,LEEWAY=60_000,MAX_TOKEN=8192;
const b64=t=>{if(typeof t!=='string'||!/^[A-Za-z0-9_-]+$/.test(t)||t.length%4===1)throw new TypeError('b64');const b=atob(t.replace(/-/g,'+').replace(/_/g,'/'));return Uint8Array.from(b,c=>c.charCodeAt(0));};
const segment=s=>{try{const bytes=b64(s);return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{return undefined;}};
// getKey(kid) returns a public RSA JWK (kty RSA, n, e) or undefined. Production supplies Google's JWKS fetch; tests inject.
export async function verifyGoogleIdToken({token,audiences,getKey,now,authorizedParties=[]}){
 try{
  if(typeof token!=='string'||token.length>MAX_TOKEN||!Array.isArray(audiences)||!audiences.length||typeof getKey!=='function'||!Number.isSafeInteger(now))return undefined;
  const parts=token.split('.');if(parts.length!==3)return undefined;
  const header=segment(parts[0]),claims=segment(parts[1]);
  if(!header||!claims||header.alg!=='RS256'||typeof header.kid!=='string'||header.kid.length>128||header.crit!==undefined)return undefined;
  const jwk=await getKey(header.kid);if(!jwk||jwk.kty!=='RSA'||typeof jwk.n!=='string'||typeof jwk.e!=='string')return undefined;
  const key=await crypto.subtle.importKey('jwk',{kty:'RSA',n:jwk.n,e:jwk.e,alg:'RS256',ext:true},{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  const sig=b64(parts[2]);
  if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,sig,new TextEncoder().encode(parts[0]+'.'+parts[1])))return undefined;
  if(!ISS.has(claims.iss))return undefined;
  const aud=Array.isArray(claims.aud)?claims.aud:[claims.aud];
  if(!aud.length||!aud.every(a=>typeof a==='string')||!aud.some(a=>audiences.includes(a)))return undefined;
  if(aud.length>1&&!audiences.includes(claims.azp))return undefined;
  // Optional presenter pin (the Android OAuth client ids). Configured means azp must be present and listed; unset means no pin.
  if(authorizedParties.length&&!authorizedParties.includes(claims.azp))return undefined;
  if(!Number.isSafeInteger(claims.exp)||claims.exp*1000<=now-0||!Number.isSafeInteger(claims.iat)||claims.iat*1000>now+LEEWAY)return undefined;
  if(typeof claims.nonce!=='string'||typeof claims.sub!=='string'||typeof claims.email!=='string'||claims.email_verified!==true)return undefined;
  return {...claims,iss:'https://accounts.google.com'};
 }catch{return undefined;}
}
const bind=renewalKey=>'native-google-v1:'+renewalKey;
export class NativeGoogle{
 constructor(db,{native,audiences=[],authorizedParties=[],getKey,clock=Date.now,accounts=new GoogleAccountService(db,{clock}),enrollment=new FirstPasskeyEnrollment(db,{clock}),continuations,protection=new ExtraVerification(db,{clock}),notify}={}){
  Object.assign(this,{notify,protection,db,native,enrollment,continuations,audiences:audiences.filter(a=>typeof a==='string'&&a.endsWith('.apps.googleusercontent.com')),authorizedParties:authorizedParties.filter(a=>typeof a==='string'&&a.endsWith('.apps.googleusercontent.com')),getKey,clock,accounts});
 }
 get configured(){return this.audiences.length>0&&typeof this.getKey==='function';}
 now(){const n=this.clock();if(!Number.isSafeInteger(n)||n<0)throw new TypeError('Valid instant required');return n;}
 async begin(){
  if(!this.configured)return undefined;
  const s=generateAccessToken(),now=this.now();
  await this.db.prepare('INSERT INTO native_google_nonces (nonce_id,secret_digest,created_at,expires_at) VALUES (?1,?2,?3,?4)').bind(s.tokenId,digestToHex(await digestSecret(s.secret)),now,now+NONCE_TTL).run();
  return {nonce:s.token,expiresAt:now+NONCE_TTL};
 }
 // status: ok | browser_required | denied | unavailable
 async complete({idToken,displayName,renewalKey,recognition,remember,verify=false,platform,enroll}){
  if(!this.configured)return {status:'unavailable'};
  if(!await importRenewalKey(renewalKey))return {status:'denied'};
  const now=this.now(),claims=await verifyGoogleIdToken({token:idToken,audiences:this.audiences,authorizedParties:this.authorizedParties,getKey:this.getKey,now});if(!claims)return {status:'denied'};
  const n=parseAccessToken(claims.nonce);if(!n)return {status:'denied'};
  // One use, claimed before any account effect. A failed later step does not return the nonce.
  const claimed=await this.db.prepare('DELETE FROM native_google_nonces WHERE nonce_id=?1 AND secret_digest=?2 AND created_at<=?3 AND expires_at>?3 RETURNING nonce_id').bind(n.tokenId,digestToHex(await digestSecret(n.secret)),now).first();
  if(!claimed)return {status:'denied'};
  let identity;try{identity=googleEmailEvidence(claims);}catch{return {status:'denied'};}
  // Display text from the same picker result. Only the validated token binds
  // the Google subject and mailbox; the label is never identity evidence.
  const name=googleDisplayName(displayName);
  if(name!==undefined)identity={...identity,name};
  const account=await this.accounts.resolve(identity,{preserveMissingProfile:true});
  if(account?.status==='existing-account'&&typeof this.continuations==='function'){
   // The Google subject is not linked yet but this mailbox already has an account: same pending link the web uses. It is bound to this
   // install's renewal key, owner-bound, and only a fresh passkey step-up for that owner can link and sign in.
   const c=await this.cont(),pending=c?await c.create({identity,appState:'native',challenge:'',binding:bind(renewalKey),remember:remember===true}).catch(()=>undefined):undefined;
   return pending&&pending.kind==='link'?{status:'continue_required',continuation:{token:pending.token,email:pending.email,expiresAt:pending.expiresAt}}:{status:'browser_required'};
  }
  if(!account||!['linked','created'].includes(account.status))return {status:'browser_required'};
  const issued=await this.issue({account,identity,renewalKey,recognition,remember,verifiedAt:now,platform,enroll});
  // Protected owner on an unrecognized install: same second factor as the web. A pending bound to this install's key, approved by a signed-in
  // client picking the number; this install reads it (verifyStatus) and completes it once (verifyComplete). Never for a brand new account.
  if(verify===true&&issued.status==='browser_required'&&account.status==='linked'&&await this.protection.enabled(account.ownerId).catch(()=>false)){
   const b=await this.pendingBinding(renewalKey),p=await this.protection.createPending({ownerId:account.ownerId,generation:account.generation,issuer:identity.issuer,subject:identity.subject,challenge:b.challenge,browserBindingDigest:b.binding,remember:remember===true,context:'native'}).catch(()=>undefined);
   // Best-effort content-free poke so an already-open Home shows the request now; a failed poke never fails the sign-in attempt.
   if(p&&typeof this.notify==='function')await Promise.resolve().then(()=>this.notify(account.ownerId)).catch(()=>{});
   if(p)return {status:'verification_required',pending:{token:p.token,pendingId:p.pendingId,expiresAt:p.expiresAt}};
  }
  return issued;
 }
 // Deterministic from the install key, so complete can recompute them. The pending token is the bearer secret; the key binds it to this install.
 async pendingBinding(renewalKey){const h=await hashText(bind(renewalKey));return {challenge:h.slice(0,43),binding:await hashText(h)};}
 // waiting (with the number to show) | approved | denied | expired. No account or approver detail.
 async verifyStatus({token,renewalKey}){
  if(!await importRenewalKey(renewalKey))return {status:'denied'};
  const b=await this.pendingBinding(renewalKey),r=await this.protection.poll({token,browserBindingDigest:b.binding});
  return r.status==='waiting'?{status:'waiting',...(r.number?{number:r.number}:{})}:{status:r.status};
 }
 // Derive owner and exact action from the live native pending attempt. Never
 // accept those fields from a requester or use a discoverable sign-in proof.
 async #verifyPasskeyContext({token,renewalKey}){
  if(!await importRenewalKey(renewalKey))return undefined;
  const t=await this.protection.parseToken(token);if(!t)return undefined;
  const {binding}=await this.pendingBinding(renewalKey),now=this.now();
  const row=await this.db.prepare("SELECT p.owner_id FROM pending_logins p JOIN account_security s ON s.owner_id=p.owner_id AND s.generation=p.generation JOIN provider_identities g ON g.identity_id=p.provider_identity_id AND g.owner_id=p.owner_id AND g.revoked_at IS NULL WHERE p.pending_id=?1 AND p.secret_digest=?2 AND p.browser_binding_digest=?3 AND p.context='native' AND p.created_at<=?4 AND p.expires_at>?4 AND p.approved_at IS NULL AND p.consumed_at IS NULL AND p.canceled_at IS NULL").bind(t.id,t.digest,binding,now).first();
  return row?{pendingId:t.id,ownerId:row.owner_id,action:ACTION.approve(t.id),binding:JSON.stringify(['native-google-protection-v1',token,binding])}:undefined;
 }
 async verifyPasskeyAvailable({token,renewalKey,passkeys}){
  const c=await this.#verifyPasskeyContext({token,renewalKey});
  return !!c&&(await passkeys.active(c.ownerId)).length>0;
 }
 async verifyPasskeyBegin({token,renewalKey,passkeys}){
  const c=await this.#verifyPasskeyContext({token,renewalKey});
  if(!c||!(await passkeys.active(c.ownerId)).length)return undefined;
  return passkeys.begin({purpose:'step-up',ownerId:c.ownerId,binding:c.binding,action:c.action});
 }
 async verifyPasskeyFinish({token,renewalKey,passkeys,ceremony,response}){
  const c=await this.#verifyPasskeyContext({token,renewalKey});if(!c)return false;
  const proof=await passkeys.finishAuthentication({token:ceremony,ownerId:c.ownerId,binding:c.binding,action:c.action,response});
  return !!proof&&await this.protection.approveWithPasskey({proof,pendingId:c.pendingId})===true;
 }
 // Requester wait-socket ticket, only for THIS install (the pending token alone is not enough: the key binding must match).
 async verifyWaitTicket({token,renewalKey}){
  if(!await importRenewalKey(renewalKey))return undefined;
  const t=await this.protection.parseToken(token);if(!t)return undefined;
  return this.protection.waitTicket({id:t.id,digest:t.digest,browserBindingDigest:(await this.pendingBinding(renewalKey)).binding});
 }
 // Lost-response recovery. The issuance batch consumes the pending in the SAME write that creates the device, at the same instant, so a
 // consumed pending whose binding is this install's key and that has an unrevoked android device with this exact key created at that
 // instant IS the earlier successful issuance. It returns only the device id (never a secret): the client re-derives access by the
 // signed renew it already has, exactly like the exchange replay. Anything else is the same generic refusal.
 async #issuedFor({token,renewalKey}){
  const t=await this.protection.parseToken(token);if(!t)return undefined;
  const b=await this.pendingBinding(renewalKey),now=this.now();
  const row=await this.db.prepare("SELECT d.device_id FROM pending_logins p JOIN device_sessions d ON d.owner_id=p.owner_id AND d.created_at=p.consumed_at AND d.client_kind='android' AND d.revoked_at IS NULL AND d.expires_at>?3 JOIN native_keys k ON k.device_id=d.device_id AND k.public_key=?4 WHERE p.pending_id=?1 AND p.secret_digest=?2 AND p.browser_binding_digest=?5 AND p.consumed_at IS NOT NULL AND p.approved_at IS NOT NULL AND p.consumed_at>?6").bind(t.id,t.digest,now,renewalKey,b.binding,now-RECOVERY_WINDOW).first();
  return row?.device_id;
 }
 async verifyComplete({token,renewalKey,recognition,platform,enroll}){
  if(!await importRenewalKey(renewalKey))return {status:'denied'};
  const b=await this.pendingBinding(renewalKey),r=await this.protection.poll({token,browserBindingDigest:b.binding});
  if(r.status==='waiting')return {status:'waiting'};
  if(r.status==='denied'){const deviceId=await this.#issuedFor({token,renewalKey});return deviceId?{status:'existing',deviceId}:{status:'denied'};}
  if(r.status!=='approved')return {status:'denied'};
  const t=await this.protection.parseToken(token),row=await this.db.prepare('SELECT p.owner_id,p.generation,p.remember,g.issuer,g.subject FROM pending_logins p JOIN provider_identities g ON g.identity_id=p.provider_identity_id WHERE p.pending_id=?1 AND p.secret_digest=?2').bind(t.id,t.digest).first();
  if(!row)return {status:'denied'};
  const out=await this.issue({account:{ownerId:row.owner_id,generation:row.generation},identity:{issuer:row.issuer,subject:row.subject},renewalKey,recognition,platform,remember:row.remember===1,verifiedAt:this.now(),enroll,pending:{id:t.id,digest:t.digest,challenge:b.challenge,binding:b.binding}});
  return out.status==='ok'?out:{status:'denied'};
 }
 async issue({account,identity,renewalKey,recognition,remember,strong=false,verifiedAt,pending,platform,enroll}){
  // Same recognition model as web: a presented token counts only for this owner, generation and Google link; remember mints one unless a valid one exists.
  let recog;const parsed=recognition===undefined?undefined:parseAccessToken(recognition);
  if(parsed)recog={id:parsed.tokenId,digest:digestToHex(await digestSecret(parsed.secret))};
  const valid=recog?await this.db.prepare('SELECT 1 x FROM recognized_browsers r LEFT JOIN provider_identities g ON g.identity_id=r.provider_identity_id WHERE r.recognition_id=?1 AND r.secret_digest=?2 AND r.owner_id=?3 AND r.generation=?4 AND r.revoked_at IS NULL AND (r.provider_identity_id IS NULL OR (g.revoked_at IS NULL AND g.issuer=?5 AND g.subject=?6))').bind(recog.id,recog.digest,account.ownerId,account.generation,identity.issuer,identity.subject).first():null;
  let fresh;if(remember!==false&&!valid){const t=generateAccessToken();fresh={id:t.tokenId,digest:digestToHex(await digestSecret(t.secret)),token:t.token};}
  const device=await this.native.issueProvider({ownerId:account.ownerId,generation:account.generation,issuer:identity.issuer,subject:identity.subject,renewalKey,recognition:valid?recog:undefined,newRecognition:fresh,strong,pending,platform,enroll});
  if(!device)return {status:'browser_required'};
  if(fresh&&device.recorded)device.recognition=fresh.token;
  // Optional first-method grant (Google-only account, 120 s, key possession only). Absent when any strong method already exists.
  const grant=await this.enrollment.issue({ownerId:account.ownerId,deviceId:device.deviceId,generation:account.generation,issuer:identity.issuer,subject:identity.subject,verifiedAt}).catch(()=>undefined);
  return {status:'ok',device:grant?{...device,enrollGrant:grant.token}:device};
 }

 // A missing or failing continuation factory (for example the code keyring is unavailable) disables the continue step only.
 async cont(){try{return typeof this.continuations==='function'?await this.continuations():undefined;}catch{return undefined;}}
 // Pending link validated: exists, owner-bound, not link-only, and created for THIS install's renewal key. Oracle-free (undefined for any miss).
 async pending(token,renewalKey){
  if(typeof this.continuations!=='function'||typeof token!=='string'||!await importRenewalKey(renewalKey))return undefined;
  const c=await this.cont(),q=c&&await c.read(token).catch(()=>undefined);
  if(!q||!q.data.ownerId||q.data.linkOnly||await hashText(bind(renewalKey))!==q.r.binding_digest)return undefined;
  return {c,q};
 }
 async continueBegin({token,renewalKey}){const p=await this.pending(token,renewalKey);return p?p.c.beginLink(token):undefined;}
 // Passkey step-up for this owner and this exact Google identity links it and (single use, 60 s) signs the install in. A fresh passkey proof is a strong method, so the new-device gate is not asked again.
 async continueFinish({token,renewalKey,ceremony,response,recognition,platform}){
  const p=await this.pending(token,renewalKey);if(!p)return {status:'denied'};
  let ok=false;try{ok=await p.c.verify({token,ceremony,response});}catch{ok=false;}if(!ok)return {status:'denied'};
  const data=await p.c.consume({token,binding:bind(renewalKey)});if(!data?.ownerId)return {status:'denied'};
  const account=await this.accounts.resolve(data.identity,{preserveMissingProfile:true});
  if(account?.status!=='linked'||account.ownerId!==data.ownerId||account.generation!==data.expectedGeneration)return {status:'denied'};
  const r=await this.issue({account,identity:data.identity,renewalKey,recognition,remember:data.remember===true,strong:true,verifiedAt:this.now(),platform});
  return r.status==='ok'?r:{status:'denied'};
 }
}
