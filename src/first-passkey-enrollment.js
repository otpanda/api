import {generateAccessToken,parseAccessToken,digestSecret,digestToHex} from './tokens.js';
import {hashText} from './sessions.js';
import {PasskeyService,verifiedRegistration} from './passkey-service.js';
import {storeAaguid} from './passkey-providers.js';
const parse=async token=>{const p=parseAccessToken(token);return p?{id:p.tokenId,hash:digestToHex(await digestSecret(p.secret))}:undefined;};
// Bounded receipt horizon, aligned with the native exchange outcome receipts (30 days).
const RECEIPT_TTL=30*24*60*60*1000,RESULT='{"status":"registered"}';
// Live eligibility an exact receipt replay re-checks: the grant-bound device session, its Google
// provider link and the account security generation are still valid, and the registered credential
// itself is unrevoked. Params: device ?D owner ?O gen ?G now ?N credential ?C
const ELIGIBLE=(D,O,G,N,C)=>`EXISTS(SELECT 1 FROM device_sessions d JOIN account_security s ON s.owner_id=d.owner_id JOIN provider_identities i ON i.identity_id=d.provider_identity_id AND i.owner_id=d.owner_id WHERE d.device_id=${D} AND d.owner_id=${O} AND d.generation=${G} AND s.generation=${G} AND d.revoked_at IS NULL AND d.expires_at>${N} AND i.revoked_at IS NULL) AND EXISTS(SELECT 1 FROM passkey_credentials pc WHERE pc.credential_id=${C} AND pc.owner_id=${O} AND pc.revoked_at IS NULL)`;
export class FirstPasskeyEnrollment {
 constructor(db,{clock=Date.now,passkeys=new PasskeyService(db,{clock})}={}){Object.assign(this,{db,clock,passkeys});}
 async issue({ownerId,deviceId,generation,issuer,subject,verifiedAt}){
  const now=this.clock();if(issuer!=='https://accounts.google.com'||!Number.isSafeInteger(verifiedAt)||now<verifiedAt||now-verifiedAt>=120000)return;
  const t=generateAccessToken(),p=await parse(t.token),expiresAt=Math.min(verifiedAt+120000,now+120000);
  const r=await this.db.prepare("INSERT INTO google_enrollment_grants(grant_id,secret_digest,owner_id,device_id,generation,issuer,subject,created_at,expires_at) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM device_sessions d JOIN account_security s ON s.owner_id=d.owner_id JOIN provider_identities i ON i.identity_id=d.provider_identity_id AND i.owner_id=d.owner_id WHERE d.device_id=?4 AND d.owner_id=?3 AND d.generation=?5 AND s.generation=?5 AND d.revoked_at IS NULL AND d.expires_at>?8 AND i.revoked_at IS NULL AND i.issuer=?6 AND i.subject=?7) AND NOT EXISTS(SELECT 1 FROM passkey_credentials WHERE owner_id=?3 AND revoked_at IS NULL) AND NOT EXISTS(SELECT 1 FROM durable_device_keys WHERE owner_id=?3 AND revoked_at IS NULL)").bind(p.id,p.hash,ownerId,deviceId,generation,issuer,subject,now,expiresAt).run();return r.meta.changes===1?{token:t.token,expiresAt}:undefined;
 }
 async begin({user,grant}){
  const p=await parse(grant);if(!p)return;const now=this.clock();
  const row=await this.db.prepare('SELECT grant_id FROM google_enrollment_grants WHERE grant_id=?1 AND secret_digest=?2 AND owner_id=?3 AND device_id=?4 AND generation=?5 AND created_at<=?6 AND expires_at>?6 AND consumed_at IS NULL').bind(p.id,p.hash,user.ownerId,user.deviceId,user.generation,now).first();if(!row)return;
  return this.passkeys.begin({purpose:'register',ownerId:user.ownerId,binding:grant,action:JSON.stringify(['first-passkey',user.ownerId,user.deviceId,p.id])});
 }
 // Exact-request receipt lookup: undefined when no receipt exists for this ceremony token, true when
 // the IDENTICAL request settles against a still-eligible account, false for any changed/unknown request.
 async #receipt({t,p,user,credId,requestDigest,now}){
  const r=await this.db.prepare('SELECT * FROM first_passkey_receipts WHERE challenge_id=?1 AND secret_digest=?2').bind(t.id,t.hash).first();
  if(!r)return undefined;
  if(r.grant_id!==p.id||r.grant_digest!==p.hash||r.owner_id!==user.ownerId||r.session_device_id!==user.deviceId||r.generation!==user.generation||r.credential_id!==credId||r.request_digest!==requestDigest||r.expires_at<=now)return false;
  return await this.db.prepare(`SELECT 1 AS ok WHERE ${ELIGIBLE('?1','?2','?3','?4','?5')}`).bind(user.deviceId,user.ownerId,user.generation,now,credId).first()?true:false;
 }
 async finish({user,grant,token,response}){
  const p=await parse(grant),t=await parse(typeof token==='string'?token:'');if(!p||!t)return false;
  const now=this.clock(),credId=typeof response?.id==='string'?response.id:'',requestDigest=await hashText(JSON.stringify(response??null));
  const seen=await this.#receipt({t,p,user,credId,requestDigest,now});if(seen!==undefined)return seen;
  const row=await this.db.prepare('SELECT grant_id FROM google_enrollment_grants WHERE grant_id=?1 AND secret_digest=?2 AND owner_id=?3 AND device_id=?4 AND generation=?5 AND created_at<=?6 AND expires_at>?6 AND consumed_at IS NULL').bind(p.id,p.hash,user.ownerId,user.deviceId,user.generation,now).first();if(!row)return false;
  const ceremony=await this.passkeys.claim({token,purpose:'register',ownerId:user.ownerId,binding:grant,action:JSON.stringify(['first-passkey',user.ownerId,user.deviceId,p.id])});
  // A lost ceremony claim can be the identical request's lost-response race: settle from the receipt if it committed.
  if(!ceremony||ceremony.generation!==user.generation)return (await this.#receipt({t,p,user,credId,requestDigest,now:this.clock()}))===true;
  const record=await verifiedRegistration(this.passkeys.verifier,response,ceremony.challenge);if(!record)return false;
  const completed=this.clock();if(completed<ceremony.created_at||completed>=ceremony.expires_at)return false;
  const {c,transports,deviceType,backedUp}=record;
  // Grant consumption, the credential row and the exact-request receipt commit in ONE batch or not at all.
  // The grant update is self-guarded; the credential insert requires that consume (changes()=1); the receipt's
  // NOT NULL result rolls the whole batch back unless the credential statement changed exactly one row.
  try{
   await this.db.batch([
    this.db.prepare('UPDATE google_enrollment_grants SET consumed_at=?1 WHERE grant_id=?2 AND secret_digest=?3 AND owner_id=?4 AND device_id=?5 AND generation=?6 AND consumed_at IS NULL AND expires_at>?1').bind(completed,p.id,p.hash,user.ownerId,user.deviceId,user.generation),
    this.db.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE changes()=1 AND NOT EXISTS(SELECT 1 FROM passkey_credentials WHERE owner_id=?2 AND revoked_at IS NULL) AND NOT EXISTS(SELECT 1 FROM durable_device_keys WHERE owner_id=?2 AND revoked_at IS NULL) AND EXISTS(SELECT 1 FROM device_sessions d JOIN account_security s ON s.owner_id=d.owner_id JOIN provider_identities i ON i.identity_id=d.provider_identity_id AND i.owner_id=d.owner_id WHERE i.revoked_at IS NULL AND d.device_id=?9 AND d.owner_id=?2 AND d.revoked_at IS NULL AND d.expires_at>?8 AND d.generation=?10 AND s.generation=?10) ON CONFLICT(credential_id) DO NOTHING').bind(c.id,user.ownerId,Array.from(c.publicKey),c.counter,JSON.stringify(transports),deviceType,backedUp,completed,user.deviceId,user.generation),
    this.db.prepare('INSERT INTO first_passkey_receipts(challenge_id,secret_digest,grant_id,grant_digest,owner_id,session_device_id,generation,credential_id,request_digest,result_json,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,CASE WHEN changes()=1 THEN ?10 END,?11,?12)').bind(t.id,t.hash,p.id,p.hash,user.ownerId,user.deviceId,user.generation,c.id,requestDigest,RESULT,completed,completed+RECEIPT_TTL),
   ]);
  }catch{return (await this.#receipt({t,p,user,credId,requestDigest,now:this.clock()}))===true;}
  await storeAaguid(this.db,{credentialId:c.id,ownerId:user.ownerId,aaguid:record.aaguid});return true;
 }
}
