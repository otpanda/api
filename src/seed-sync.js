// Inactive native seed-sync service (own entries only, device-encrypted, download only). Nothing here is mounted; see docs/seed-sync.md.
// Authorities: a live android session (caller), a seed-sync key enrolled under a fresh action-bound passkey proof, one-use challenges
// consumed atomically BEFORE any decrypt or seal, and the account generation checked per request. Definitive purge codes are returned
// only after the request's signature verified; everything else is the opaque undefined.
import {hashText,takeRateLimit} from './sessions.js';
import {generateAccessToken,parseAccessToken,digestSecret,digestToHex,base64urlEncode,base64urlDecode} from './tokens.js';
import {importDevicePublicKey} from './device-key-proof.js';
import {secretHash} from './seed-sync-signin.js';
import {verifySeedSyncProof,verifySeedSyncDisableNotice,PROOF_TTL} from './seed-sync-proof.js';
import {importClientEphemeral,sealBatch,sha256Hex} from './seed-sync-seal.js';
import {SESSION_METHOD_JOIN_DELEGATED as MJ,SESSION_METHOD_ACTIVE_DELEGATED as MA} from './session-method.js';
// Rows one snapshot page carries. This is a PAGE size, not a ceiling on a vault: a client reads as
// many pages as it needs (see the cursor contract in docs/seed-sync.md), so the page stays small
// enough that one answer and one request's CPU are short.
export const SNAPSHOT_CAP=100,
// Entries one signed pull request may carry. This is a bound on a REQUEST, not on an account: an
// account has no ceiling on how many entries it can hold offline (the owner rejected one, Dec 25:
// "Limits should be way higher than we ever expect to need"). A client pulls a large vault as several
// batches of this size and publishes once at the end (app#748), so a big vault costs more requests and
// never a refusal. The number is where the Free plan's per-invocation budget lands: 50 D1 queries per
// invocation and 10 ms CPU, against a pull that reads ids in chunks of 90, plus its own bookkeeping.
MAX_PULL=100,
// A pull is charged by the seeds it carries, not by that it happened. The owner
// rejected a tight cap on offline codes (Dec 25: "Limits should be way higher
// than we ever expect to need"), so this is headroom, not a product limit: a
// whole vault per request, ten of them a minute, and a retry is never refused.
SEED_PULL_BUDGET=10000,TOMBSTONE_LIMIT=200,TOMBSTONE_RETENTION=30*86400000,MAX_ACTIVE_KEYS=20,MAX_KEY_CHALLENGES=8,
// Begins per minute per (purpose, key). Every page and every batch is a begin, so this is a pacing
// limit, not a size limit: a large vault needs many pages and many batches, and a client that reaches
// it waits and carries on rather than failing. Twelve a minute made it a size limit - twelve pages
// capped an account at 1,200 entries - which is exactly the ceiling the owner rejected.
KEY_PULLS_PER_MINUTE=200,MAX_ENROLL_CHALLENGES=32;
export const ALGORITHMS=Object.freeze(['SHA-1','SHA-256','SHA-512']);
const keyText=j=>JSON.stringify({kty:j.kty,crv:j.crv,x:j.x,y:j.y});
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(v);
// A snapshot cursor is opaque to the client: the entry it resumes after, and the owner revision the
// page was cut from, joined by a dot an entry id can never contain.
const CURSOR=/^([A-Za-z0-9_-]{1,128})\.([0-9]{1,15})$/;
const parseCursor=v=>{if(typeof v!=='string')return null;const m=CURSOR.exec(v);return m?{entryId:m[1],revision:Number(m[2])}:null;};
const keyIdOk=v=>typeof v==='string'&&/^[0-9a-f]{32}$/.test(v);
const installOk=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{22,64}$/.test(v);
const epochOk=v=>Number.isSafeInteger(v)&&v>=0;
const hexBytes=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
// v2: the client-proposed native key id is part of the digest the passkey step-up authorizes. Order: label, owner, install, keyId, key text, generation.
export const seedSyncEnrollAction=async({ownerId,installId,keyId,publicJwk,generation})=>{if(!keyIdOk(keyId))throw new TypeError('32-hex key id required');await importDevicePublicKey(publicJwk);return hashText(JSON.stringify(['seed-sync-enroll-v2',ownerId,installId,keyId,keyText(publicJwk),generation]));};
export const seedSyncEnrollBinding=(ownerId,deviceId,actionDigest)=>hashText(JSON.stringify(['seed-sync-enroll-binding-v1',ownerId,deviceId,actionDigest]));
export const entriesDigest=entries=>hashText(JSON.stringify([...entries].sort((a,b)=>a.entryId<b.entryId?-1:1).map(e=>[e.entryId,e.seedVersion])));
export function representable(r){
 if(r.algorithm==null||r.digits==null||r.period==null||r.seed_bytes==null)return 'metadata_pending';
 if(!ALGORITHMS.includes(r.algorithm)||!Number.isInteger(r.digits)||r.digits<6||r.digits>10||!Number.isSafeInteger(r.period)||r.period<1||r.period>86400||!Number.isInteger(r.seed_bytes)||r.seed_bytes<10||r.seed_bytes>128)return 'unsupported';
 return undefined;
}
// Active android session of the caller (D device, O owner, G generation, N now).
const SESSION=(D,O,G,N)=>`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=${D} AND d.owner_id=${O} AND d.client_kind='android' AND d.generation=${G} AND s.generation=${G} AND d.revoked_at IS NULL AND d.expires_at>${N} AND ${MA})`;
export class SeedSync {
 constructor({db,cipher,clock=Date.now}={}){if(!db||!cipher)throw new TypeError('db and seed cipher required');Object.assign(this,{db,cipher,clock});}
 now(){const n=this.clock();if(!Number.isSafeInteger(n)||n<0)throw new TypeError('Valid instant required');return n;}
 // Key active at its generation AND the caller's android session still live: used right before anything is released.
 async #live(row){
  const now=this.now();
  return !!await this.db.prepare(`SELECT 1 x FROM seed_sync_keys k JOIN account_security s ON s.owner_id=k.owner_id AND s.generation=k.generation WHERE k.key_id=?1 AND k.owner_id=?2 AND k.revoked_at IS NULL AND k.generation=?3 AND ${SESSION('?4','?2','?3','?5')}`).bind(row.key_id,row.owner_id,row.generation,row.device_id,now).first();
 }
 async #sweep(now){await this.db.prepare('DELETE FROM seed_sync_challenges WHERE challenge_id IN (SELECT challenge_id FROM seed_sync_challenges WHERE expires_at<=?1 ORDER BY expires_at LIMIT 64)').bind(now).run();}
 async #event(ownerId,keyId,kind,reason){try{await this.db.prepare('INSERT INTO seed_sync_events(owner_id,key_id,kind,reason,created_at) VALUES(?1,?2,?3,?4,?5)').bind(ownerId,keyId??null,kind,reason??null,this.now()).run();}catch{/* audit must not change the outcome */}}
 async #issue(row){
  const now=this.now();await this.#sweep(now);
  const secret=generateAccessToken(),nonce=base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),expiresAt=now+PROOF_TTL;
  const cap=row.purpose==='seed-sync-enroll'?`(SELECT count(*) FROM seed_sync_challenges WHERE owner_id=?3 AND purpose='seed-sync-enroll' AND expires_at>?13 AND used_at IS NULL)<${MAX_ENROLL_CHALLENGES}`:`(SELECT count(*) FROM seed_sync_challenges WHERE key_id=?4 AND expires_at>?13 AND used_at IS NULL)<${MAX_KEY_CHALLENGES}`;
  const r=await this.db.prepare(`INSERT INTO seed_sync_challenges(challenge_id,secret_digest,owner_id,key_id,device_id,install_id,generation,purpose,epoch,nonce,action_digest,public_jwk,credential_id,ephemeral_key,entries,created_at,expires_at,install_key_count,predecessor_key_id) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?14,?15,?16,?13,?17,CASE WHEN ?8='seed-sync-enroll' THEN (SELECT count(*) FROM seed_sync_keys WHERE owner_id=?3 AND install_id=?6) END,CASE WHEN ?8='seed-sync-enroll' THEN (SELECT key_id FROM seed_sync_keys WHERE owner_id=?3 AND install_id=?6 AND revoked_at IS NULL) END WHERE ${SESSION('?5','?3','?7','?13')} AND ${cap}`)
   .bind(secret.tokenId,digestToHex(await digestSecret(secret.secret)),row.ownerId,row.keyId,row.deviceId,row.installId??null,row.generation,row.purpose,row.epoch??null,nonce,row.actionDigest??null,row.publicJwk??null,now,row.credentialId??null,row.ephemeralKey??null,row.entries??null,expiresAt).run();
  return r.meta.changes>=1?{token:secret.token,nonce,expiresAt}:undefined;
 }
 // Enrollment: one passkey step-up (strongProof from PasskeyService.finishAuthentication, never a body-supplied assertion), then the
 // new key signs a one-use challenge. A new enrollment for the same install atomically supersedes the previous key.
 async enrollBegin({user,installId,keyId,publicJwk,strongProof}){
  try{
   if(!installOk(installId)||!keyIdOk(keyId))return;
   const action=await seedSyncEnrollAction({ownerId:user.ownerId,installId,keyId,publicJwk,generation:user.generation}),p=strongProof,now=this.now();
   if(!p||p.purpose!=='step-up'||p.ownerId!==user.ownerId||p.generation!==user.generation||p.actionDigest!==action||typeof p.credentialId!=='string'||!Number.isSafeInteger(p.verifiedAt)||p.verifiedAt>now||now-p.verifiedAt>=PROOF_TTL)return;
   const digest=await hashText(keyText(publicJwk));
   if(await this.db.prepare('SELECT 1 x FROM seed_sync_keys WHERE (owner_id=?1 AND public_key_digest=?2) OR key_id=?3').bind(user.ownerId,digest,keyId).first())return; // fresh key and fresh id every enrollment (advisory: finish re-checks atomically)
   const c=await this.#issue({purpose:'seed-sync-enroll',ownerId:user.ownerId,keyId,deviceId:user.deviceId,installId,generation:user.generation,actionDigest:action,publicJwk:keyText(publicJwk),credentialId:p.credentialId});
   return c?{token:c.token,challenge:{ownerId:user.ownerId,keyId,installId,generation:user.generation,challenge:c.nonce,actionDigest:action,expiresAt:c.expiresAt}}:undefined;
  }catch{return;}
 }
 // Seed-scoped context for enrollment bootstrap: the caller's own live android session and current account generation, nothing else.
 // A hint only: the v2 action digest, the passkey step-up and the finish guards decide, so a stale value fails closed.
 async context({user}){
  try{
   const g=await this.db.prepare(`SELECT s.generation AS g FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?1 AND d.owner_id=?2 AND d.client_kind='android' AND d.generation=?3 AND s.generation=?3 AND d.revoked_at IS NULL AND d.expires_at>?4 AND ${MA}`).bind(user.deviceId,user.ownerId,user.generation,this.now()).first();
   return g&&Number.isSafeInteger(g.g)&&g.g>=0?{generation:g.g}:undefined;
  }catch{return;}
 }
 async #claim(purpose,{user,token}){
  const t=parseAccessToken(token);if(!t)return;const now=this.now();
  const row=await this.db.prepare('UPDATE seed_sync_challenges SET used_at=?5 WHERE challenge_id=?1 AND secret_digest=?2 AND purpose=?3 AND owner_id=?4 AND device_id=?6 AND used_at IS NULL AND created_at<=?5 AND expires_at>?5 RETURNING *').bind(t.tokenId,digestToHex(await digestSecret(t.secret)),purpose,user.ownerId,now,user.deviceId).first();
  return row?{row,now}:undefined;
 }
 async enrollFinish({user,token,signature}){
  try{
   const c=await this.#claim('seed-sync-enroll',{user,token});if(!c)return;const {row}=c;
   const ch={ownerId:row.owner_id,keyId:row.key_id,installId:row.install_id,generation:row.generation,challenge:row.nonce,actionDigest:row.action_digest,expiresAt:row.expires_at};
   if(!await verifySeedSyncProof({jwk:JSON.parse(row.public_jwk),purpose:'seed-sync-enroll',challenge:ch,signature,now:this.now()}))return;
   const at=this.now();if(at>=row.expires_at)return;
   const digest=await hashText(row.public_jwk);
   const guard=`${SESSION('?9','?2','?4','?5')} AND ((?6 IS NOT NULL AND EXISTS(SELECT 1 FROM passkey_credentials WHERE credential_id=?6 AND owner_id=?2 AND revoked_at IS NULL)) OR (?6 IS NULL AND EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?9 AND owner_id=?2 AND credential_id IS NULL AND provider_identity_id IS NOT NULL))) AND (SELECT count(*) FROM seed_sync_keys WHERE owner_id=?2 AND generation=?4 AND revoked_at IS NULL AND install_id!=?8)<${MAX_ACTIVE_KEYS}`;
   // Install-state fence. The challenge stored (n, a) at begin: n = rows (active or revoked, insert-only) for this (owner, install), a = the active key or NULL.
   // Commit only if n is unchanged (no enrollment since begin), the new id and public key are free, and the install has no active key left after the
   // supersede below. A predecessor must have been revoked by THIS batch's own UPDATE (changes()=1 on the directly preceding statement), never by
   // anything that merely happened earlier: a late finish after a newer enrollment, a disable or a remote revoke cannot commit or supersede.
   const unchanged=`(SELECT count(*) FROM seed_sync_keys WHERE owner_id=?2 AND install_id=?8)=?10 AND NOT EXISTS(SELECT 1 FROM seed_sync_keys WHERE key_id=?1 OR (owner_id=?2 AND public_key_digest=?7))`;
   // ONE shared predicate for the supersede UPDATE and the key INSERT: a guard can never let the revoke run while the insert is blocked (the INSERT only adds
   // conditions). Pinned by a test that blocks each component and checks the predecessor stays active.
   const shared=`${unchanged} AND ${guard}`;
   const n=row.install_key_count,pred=row.predecessor_key_id??null;
   if(!Number.isSafeInteger(n)||n<0)return;
   const [,ins]=await this.db.batch([
    this.db.prepare(`UPDATE seed_sync_keys SET revoked_at=?5,revoked_reason='superseded' WHERE owner_id=?2 AND install_id=?8 AND revoked_at IS NULL AND ?11 IS NOT NULL AND key_id=?11 AND key_id!=?1 AND ${shared}`).bind(row.key_id,row.owner_id,row.public_jwk,row.generation,at,row.credential_id,digest,row.install_id,user.deviceId,n,pred),
    this.db.prepare(`INSERT INTO seed_sync_keys(key_id,owner_id,install_id,public_jwk,public_key_digest,generation,credential_id,created_at,last_device_id,enrolled_device_id) SELECT ?1,?2,?8,?3,?7,?4,?6,?5,?9,(SELECT g.device_id FROM seed_sync_signin_grants g WHERE g.key_id=?1 AND g.device_id=?9 AND g.owner_id=?2 AND g.consumed_at IS NOT NULL) WHERE NOT EXISTS(SELECT 1 FROM seed_sync_keys WHERE owner_id=?2 AND install_id=?8 AND revoked_at IS NULL) AND (?11 IS NULL OR changes()=1) AND ${shared}`).bind(row.key_id,row.owner_id,row.public_jwk,row.generation,at,row.credential_id,digest,row.install_id,user.deviceId,n,pred),
    // New-device security notice, atomic with the key: only if the key INSERT directly before it inserted a row. Only this delivery-capable writer queues sendable mail (migration 0096).
    this.db.prepare("INSERT INTO seed_sync_notices(notice_id,owner_id,key_id,kind,created_at,delivery_ready) SELECT ?3,?2,?1,'enrolled',?4,1 WHERE changes()=1 AND EXISTS(SELECT 1 FROM seed_sync_keys WHERE key_id=?1 AND owner_id=?2 AND revoked_at IS NULL)").bind(row.key_id,row.owner_id,crypto.randomUUID(),at),
   ]);
   if(ins.meta.changes<1)return;
   await this.#event(row.owner_id,row.key_id,'enrolled');
   return {keyId:row.key_id};
  }catch(e){return;}
 }
 // Enrollment with the grant a passkey sign-in left for THIS session (seed-sync-signin.js): the passkey ceremony authorized whoever holds the secret whose hash it carried,
 // so no second step-up. The grant is consumed first, atomically (one use); the key still signs the one-use challenge at enrollFinish, whose guards
 // (live session, active credential, key cap, install fence) are unchanged.
 async enrollBeginWithGrant({user,installId,keyId,publicJwk,grant,secret}){
  try{
   if(!installOk(installId)||!keyIdOk(keyId))return;
   const g=parseAccessToken(grant),sh=await secretHash(secret);if(!g||!sh)return;
   const action=await seedSyncEnrollAction({ownerId:user.ownerId,installId,keyId,publicJwk,generation:user.generation}),now=this.now(),digest=await hashText(keyText(publicJwk));
   if(await this.db.prepare('SELECT 1 x FROM seed_sync_keys WHERE (owner_id=?1 AND public_key_digest=?2) OR key_id=?3').bind(user.ownerId,digest,keyId).first())return;
   const claim=await this.db.prepare(`UPDATE seed_sync_signin_grants SET consumed_at=?1,key_id=?8 WHERE grant_id=?2 AND secret_digest=?3 AND device_id=?4 AND owner_id=?5 AND generation=?6 AND secret_hash=?9 AND consumed_at IS NULL AND created_at<=?1 AND expires_at>?1 AND ${SESSION('?4','?5','?6','?1')} RETURNING credential_id`).bind(now,g.tokenId,digestToHex(await digestSecret(g.secret)),user.deviceId,user.ownerId,user.generation,installId,keyId,sh).first();
   if(!claim)return;
   const c=await this.#issue({purpose:'seed-sync-enroll',ownerId:user.ownerId,keyId,deviceId:user.deviceId,installId,generation:user.generation,actionDigest:action,publicJwk:keyText(publicJwk),credentialId:claim.credential_id});
   return c?{token:c.token,challenge:{ownerId:user.ownerId,keyId,installId,generation:user.generation,challenge:c.nonce,actionDigest:action,expiresAt:c.expiresAt}}:undefined;
  }catch{return;}
 }
 // Link without enrollment: a sign-in whose install is already enrolled consumes its grant to move the
 // session link, so Devices & sessions shows "Works offline" on the new session at sign-in time instead of
 // waiting for the next seed sync to land. Same grant authority as enrollBeginWithGrant (that can plant a
 // key; moving the link is strictly weaker). Fails closed: a spent, expired or foreign grant, no active key
 // for this owner and generation, or a session that died mid-call links nothing.
 async linkSessionWithGrant({user,keyId,grant,secret}){
  try{
   if(!keyIdOk(keyId))return;
   const g=parseAccessToken(grant),sh=await secretHash(secret);if(!g||!sh)return;
   const now=this.now();
   const claim=await this.db.prepare(`UPDATE seed_sync_signin_grants SET consumed_at=?1,key_id=?7 WHERE grant_id=?2 AND secret_digest=?3 AND device_id=?4 AND owner_id=?5 AND generation=?6 AND secret_hash=?8 AND consumed_at IS NULL AND created_at<=?1 AND expires_at>?1 AND ${SESSION('?4','?5','?6','?1')} RETURNING credential_id`).bind(now,g.tokenId,digestToHex(await digestSecret(g.secret)),user.deviceId,user.ownerId,user.generation,keyId,sh).first();
   if(!claim)return;
   const linked=await this.db.prepare(`UPDATE seed_sync_keys SET last_device_id=?2 WHERE key_id=?1 AND owner_id=?3 AND generation=?4 AND revoked_at IS NULL AND ${SESSION('?2','?3','?4','?5')}`).bind(keyId,user.deviceId,user.ownerId,user.generation,now).run();
   if(linked.meta.changes<1)return;
   await this.#event(user.ownerId,keyId,'linked');
   return {linked:true};
  }catch{return;}
 }
 // Begin never reveals key state: a revoked or stale key still gets a challenge, and only the SIGNED finish returns a definitive code.
 async #beginSigned(purpose,{user,keyId,epoch,ephemeralKey,entries}){
  if(!id(keyId)||!epochOk(epoch))return;
  const k=await this.db.prepare('SELECT generation FROM seed_sync_keys WHERE key_id=?1 AND owner_id=?2').bind(keyId,user.ownerId).first();if(!k)return;
  // Per-key pull limit: an enrolled (possibly stolen) key must not be able to drain seeds at the per-owner rate.
  if(!(await takeRateLimit(this.db,'seed-sync-key:'+purpose+':'+keyId,{now:this.now(),limit:KEY_PULLS_PER_MINUTE})).allowed)return;
  return this.#issue({purpose,ownerId:user.ownerId,keyId,deviceId:user.deviceId,generation:user.generation,epoch,ephemeralKey,entries});
 }
 async snapshotBegin({user,keyId,epoch}){
  try{const c=await this.#beginSigned('seed-sync-snapshot',{user,keyId,epoch});
   return c?{token:c.token,challenge:{ownerId:user.ownerId,keyId,deviceId:user.deviceId,generation:user.generation,epoch,challenge:c.nonce,expiresAt:c.expiresAt}}:undefined;}catch{return;}
 }
 // Common signed-finish: claim atomically, verify, and only then report key/generation state.
 async #finishSigned(purpose,{user,token,signature},build){
  const c=await this.#claim(purpose,{user,token});if(!c)return;const {row}=c;
  const key=await this.db.prepare('SELECT k.public_jwk,k.revoked_at,k.generation AS key_generation,s.generation AS account_generation FROM seed_sync_keys k JOIN account_security s ON s.owner_id=k.owner_id WHERE k.key_id=?1 AND k.owner_id=?2').bind(row.key_id,row.owner_id).first();
  if(!key)return;
  const ch=await build(row);
  if(!await verifySeedSyncProof({jwk:JSON.parse(key.public_jwk),purpose,challenge:ch,signature,now:this.now()}))return;
  if(key.revoked_at!=null){await this.#event(row.owner_id,row.key_id,'denied','key-revoked');return {error:'key-revoked'};}
  if(key.key_generation!==key.account_generation||row.generation!==key.account_generation){await this.#event(row.owner_id,row.key_id,'denied','generation-changed');return {error:'generation-changed'};}
  // Link and liveness in ONE statement: a session revoked after the claim cannot be linked, and then nothing is released.
  const linked=await this.db.prepare(`UPDATE seed_sync_keys SET last_device_id=?2 WHERE key_id=?1 AND owner_id=?3 AND ${SESSION('?2','?3','?4','?5')}`).bind(row.key_id,row.device_id,row.owner_id,row.generation,this.now()).run();
  if(linked.meta.changes<1)return;
  return {row,ch};
 }
 // Snapshot: no secrets. One statement reads revision and entries atomically (a revision never newer than the data).
 async snapshotFinish({user,token,signature,after}){
  try{
   // The request shape refuses a malformed cursor before this runs; a caller that
   // reaches the service directly is refused here explicitly. In both cases the
   // one-use finish token is untouched, so a bad cursor never costs a retry.
   const cursor=parseCursor(after);
   if(after!==undefined&&after!==null&&!cursor)return {error:'invalid-request'};
   const f=await this.#finishSigned('seed-sync-snapshot',{user,token,signature},r=>({ownerId:r.owner_id,keyId:r.key_id,deviceId:r.device_id,generation:r.generation,epoch:r.epoch,challenge:r.nonce,expiresAt:r.expires_at}));
   if(!f||f.error)return f;
   const {row}=f,now=this.now();
   // Heal pre-migration rows first, so a pending row is never reported unsupported when a pull could fix it (otpanda/app#501).
   if(await this.metadataPending())await this.backfillMetadata();
   // A paging client names the last entry it already has and the page starts after it. Without one
   // this is exactly the single-page read it always was.
   const paging=after!==undefined,resume=paging&&after!==null;
   const rows=resume
    ?(await this.db.prepare(`SELECT COALESCE(o.revision,0) AS revision,s.entry_id,s.seed_version,s.algorithm,s.digits,s.period,s.seed_bytes FROM accounts a LEFT JOIN seed_sync_owner o ON o.owner_id=a.owner_id LEFT JOIN totp_seeds s ON s.owner_id=a.owner_id WHERE a.owner_id=?1 AND s.entry_id>?2 ORDER BY s.entry_id LIMIT ${SNAPSHOT_CAP+1}`).bind(row.owner_id,cursor.entryId).all()).results
    :(await this.db.prepare(`SELECT COALESCE(o.revision,0) AS revision,s.entry_id,s.seed_version,s.algorithm,s.digits,s.period,s.seed_bytes FROM accounts a LEFT JOIN seed_sync_owner o ON o.owner_id=a.owner_id LEFT JOIN totp_seeds s ON s.owner_id=a.owner_id WHERE a.owner_id=?1 ORDER BY s.entry_id LIMIT ${SNAPSHOT_CAP+1}`).bind(row.owner_id).all()).results;
   // Pages belong to one snapshot: the cursor carries the owner revision the page was cut from, and a
   // page whose snapshot has moved is refused. The revision is read by the page query itself (the LEFT
   // JOIN brings the owner row along), never by a separate statement first: a write landing between a
   // separate check and the page would otherwise be missed, and a mixed set could drop an entry yet
   // still report complete, which the client would publish.
   if(resume){
    // The rows carry the owner's revision even when the page lists nothing: a deletion between pages
    // still returns the account row, so "the rest of my vault was deleted" is refused rather than
    // answered complete at the revision the client last saw. A page with no rows at all (no account row
    // left to join from) cannot carry it, so read the owner's revision there rather than repeat the
    // cursor's: the request path cannot reach that state today, and this keeps it from ever answering
    // complete at a revision it did not read.
    const seen=rows.length?rows[0].revision:((await this.db.prepare('SELECT revision FROM seed_sync_owner WHERE owner_id=?1').bind(row.owner_id).first())?.revision??0);
    if(seen!==cursor.revision)return {error:'snapshot-moved'};
   }
   const ownerRevision=resume?cursor.revision:(rows.length?rows[0].revision:0);
   const real=rows.filter(r=>r.entry_id!=null),complete=real.length<=SNAPSHOT_CAP,use=real.slice(0,SNAPSHOT_CAP),entries=[],unsupported=[];
   for(const r of use){const why=representable(r);if(why)unsupported.push({entryId:r.entry_id,reason:why});else entries.push({entryId:r.entry_id,seedVersion:r.seed_version,algorithm:r.algorithm,digits:r.digits,period:r.period});}
   const revision=rows.length?rows[0].revision:ownerRevision;
   const tombstones=(await this.db.prepare('SELECT entry_id,revision FROM seed_sync_tombstones WHERE owner_id=?1 AND created_at>?2 ORDER BY revision DESC LIMIT ?3').bind(row.owner_id,now-TOMBSTONE_RETENTION,TOMBSTONE_LIMIT).all()).results.map(t=>({entryId:t.entry_id,revision:t.revision}));
   if(!await this.#live(row))return undefined;
   await this.db.prepare('UPDATE seed_sync_keys SET last_used_at=?2 WHERE key_id=?1').bind(row.key_id,now).run();
   const page={ownerId:row.owner_id,deviceId:row.device_id,epoch:row.epoch,challengeDigest:await hashText(row.nonce),revision,complete,maxBatch:MAX_PULL,entries,unsupported,tombstones};
   // Only a paging client is told where the next page starts: a new key in the reply would make every
   // deployed client reject the whole snapshot as a malformed answer.
   if(paging)page.nextAfter=complete?null:`${use[use.length-1].entry_id}.${revision}`;
   return page;
  }catch{return;}
 }
 async batchBegin({user,keyId,epoch,ephemeralKey,entries}){
  try{
   if(!Array.isArray(entries)||entries.length<1||entries.length>MAX_PULL||new Set(entries.map(e=>e?.entryId)).size!==entries.length)return;
   if(!entries.every(e=>e&&Object.keys(e).sort().join(',')==='entryId,seedVersion'&&id(e.entryId)&&Number.isSafeInteger(e.seedVersion)&&e.seedVersion>=1))return;
   if(!await importClientEphemeral(ephemeralKey))return;
   if(!(await takeRateLimit(this.db,'seed-sync-seeds:'+keyId,{now:this.now(),limit:SEED_PULL_BUDGET,weight:entries.length})).allowed)return;
   const sorted=[...entries].sort((a,b)=>a.entryId<b.entryId?-1:1);
   const c=await this.#beginSigned('seed-sync-batch',{user,keyId,epoch,ephemeralKey,entries:JSON.stringify(sorted)});
   return c?{token:c.token,challenge:{ownerId:user.ownerId,keyId,deviceId:user.deviceId,generation:user.generation,epoch,challenge:c.nonce,ephemeralDigest:await sha256Hex(base64urlDecode(ephemeralKey,65)),entriesDigest:await entriesDigest(sorted),expiresAt:c.expiresAt}}:undefined;
  }catch{return;}
 }
 async batchFinish({user,token,signature}){
  try{
   const f=await this.#finishSigned('seed-sync-batch',{user,token,signature},async r=>({ownerId:r.owner_id,keyId:r.key_id,deviceId:r.device_id,generation:r.generation,epoch:r.epoch,challenge:r.nonce,ephemeralDigest:await sha256Hex(base64urlDecode(r.ephemeral_key,65)),entriesDigest:await entriesDigest(JSON.parse(r.entries)),expiresAt:r.expires_at}));
   if(!f||f.error)return f;
   const {row}=f,client=await importClientEphemeral(row.ephemeral_key),requested=JSON.parse(row.entries);
   if(!client)return;
   // Same heal as the snapshot: a client that goes straight to batch must not see a pending row as unsupported (otpanda/app#501).
   if(await this.metadataPending())await this.backfillMetadata();
   const challengeDigest=await hashText(row.nonce),ephemeralDigest=f.ch.ephemeralDigest;
   const items=[],results=[];
   try{
    // One read for the whole pull, not one per entry: a single request may carry
    // every entry, and a per-entry read would put a thousand queries in it. The
    // rows come back in one snapshot, so a rotation between check and decrypt
    // still cannot seal a new seed under an old version.
    const asked=[...new Set(requested.map(e=>e.entryId))];
    const rows=await this.#seedsFor(row.owner_id,asked,'entry_id,envelope,seed_version,algorithm,digits,period,seed_bytes');
    const byEntry=new Map(rows.map(r=>[r.entry_id,r]));
    for(const e of requested){
     const r=byEntry.get(e.entryId);
     if(!r){results.push({entryId:e.entryId,status:'removed'});continue;}
     if(r.seed_version!==e.seedVersion){results.push({entryId:e.entryId,status:'stale',seedVersion:r.seed_version});continue;}
     if(representable(r)){results.push({entryId:e.entryId,status:'unsupported'});continue;}
     let secret;
     try{
      const p=JSON.parse(await this.cipher.decrypt(JSON.parse(r.envelope),{ownerId:row.owner_id,entryId:e.entryId}));
      if(!p||typeof p!=='object'||p.algorithm!==r.algorithm||p.digits!==r.digits||p.period!==r.period||typeof p.secret!=='string'||p.secret.length>171)throw new Error('bad');
      secret=base64urlDecode(p.secret,Math.floor(p.secret.length*6/8));
      if(!secret||secret.length<10||secret.length>128||secret.length!==r.seed_bytes)throw new Error('bad');
     }catch{secret?.fill(0);results.push({entryId:e.entryId,status:'unsupported'});continue;}
     items.push({entryId:e.entryId,envelope:r.envelope,meta:{algorithm:r.algorithm,digits:r.digits,period:r.period},aad:{ownerId:row.owner_id,deviceId:row.device_id,epoch:row.epoch,entryId:e.entryId,seedVersion:e.seedVersion,algorithm:r.algorithm,digits:r.digits,period:r.period},secret});
    }
    // Revalidate every version and envelope against what was just decrypted,
    // before anything is sealed. A one-entry pull is one read, so a rotation
    // during it releases nothing. A whole vault spans several id-filtered reads,
    // so this is not atomic: a rotation landing between chunks can still release
    // an earlier chunk at the version that chunk was read at. That self-heals -
    // the sealed row carries that version, the next snapshot lists the newer one,
    // and the client pulls it again.
    if(items.length){
     const current=await this.#seedsFor(row.owner_id,items.map(i=>i.entryId),'entry_id,seed_version,envelope');
     const now=new Map(current.map(r=>[r.entry_id,r]));
     for(const i of items){
      const r=now.get(i.entryId);
      if(!r||r.seed_version!==i.aad.seedVersion||r.envelope!==i.envelope){
       for(const x of items)x.secret.fill(0);
       return {ownerId:row.owner_id,deviceId:row.device_id,epoch:row.epoch,challengeDigest,serverPublicKey:null,results:[{entryId:i.entryId,status:'stale'}]};
      }
     }
    }
    // A revoke or generation bump racing the decrypts must not release anything.
    if(!await this.#live(row)){await this.#event(row.owner_id,row.key_id,'denied','revoked-during-read');return undefined;}
    const sealed=items.length?await sealBatch({client,challengeDigest,ephemeralDigest,items:items.map(i=>({aad:i.aad,secret:i.secret}))}):{serverPublicKey:null,entries:[]};
    const entries=items.map((i,n)=>({entryId:i.entryId,status:'sealed',seedVersion:i.aad.seedVersion,...i.meta,...sealed.entries[n]}));
    await this.db.prepare('UPDATE seed_sync_keys SET last_used_at=?2 WHERE key_id=?1').bind(row.key_id,this.now()).run();
    return {ownerId:row.owner_id,deviceId:row.device_id,epoch:row.epoch,challengeDigest,serverPublicKey:sealed.serverPublicKey,results:[...results,...entries]};
   }finally{for(const i of items)i.secret.fill(0);}
  }catch{return;}
 }
 // The rows for exactly these entries, in as few reads as the bind limit allows.
 // Filtering by id keeps a one-entry pull from scanning the owner's whole seed
 // table, and chunking keeps a whole-vault pull inside the parameter limit.
 async #seedsFor(ownerId,ids,columns){
  const out=[],CHUNK=90;
  for(let i=0;i<ids.length;i+=CHUNK){
   const part=ids.slice(i,i+CHUNK),holes=part.map((_,j)=>'?'+(j+2)).join(',');
   out.push(...(await this.db.prepare(`SELECT ${columns} FROM totp_seeds WHERE owner_id=?1 AND entry_id IN (${holes})`).bind(ownerId,...part).all()).results);
  }
  return out;
 }
 // Definitive key status WITHOUT a live session (a remotely signed-out device has none). Possession of the enrolled key is the only authority.
 // Begin has one shape for every input (unknown, revoked, rate-limited all look the same). Finish spends the one-use challenge first and then
 // answers only after the key's own signature verified; unknown key, expired, bad signature, replay and a missing row are all the same opaque failure.
 // It reads key and account state only: never seeds, never last_used_at, never a session. Key rows outlive session rows (see doc retention policy).
 async statusBegin({keyId}){
  const now=this.now(),fake=()=>({token:generateAccessToken().token,challenge:{keyId:typeof keyId==='string'?keyId:'',challenge:base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),expiresAt:now+PROOF_TTL}});
  try{
   if(!id(keyId))return fake();
   const k=await this.db.prepare('SELECT owner_id,generation FROM seed_sync_keys WHERE key_id=?1').bind(keyId).first();if(!k)return fake();
   if(!(await takeRateLimit(this.db,'seed-sync-key:status:'+keyId,{now,limit:KEY_PULLS_PER_MINUTE})).allowed)return fake();
   await this.#sweep(now);
   const secret=generateAccessToken(),nonce=base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),expiresAt=now+PROOF_TTL;
   const r=await this.db.prepare(`INSERT INTO seed_sync_challenges(challenge_id,secret_digest,owner_id,key_id,device_id,generation,purpose,epoch,nonce,created_at,expires_at) SELECT ?1,?2,?3,?4,'status',?5,'seed-sync-status',0,?6,?7,?8 WHERE (SELECT count(*) FROM seed_sync_challenges WHERE key_id=?4 AND expires_at>?7 AND used_at IS NULL)<${MAX_KEY_CHALLENGES}`)
    .bind(secret.tokenId,digestToHex(await digestSecret(secret.secret)),k.owner_id,keyId,k.generation,nonce,now,expiresAt).run();
   return r.meta.changes>=1?{token:secret.token,challenge:{keyId,challenge:nonce,expiresAt}}:fake();
  }catch{return fake();}
 }
 async statusFinish({token,signature}){
  try{
   const t=parseAccessToken(token);if(!t)return;const now=this.now();
   const row=await this.db.prepare("UPDATE seed_sync_challenges SET used_at=?3 WHERE challenge_id=?1 AND secret_digest=?2 AND purpose='seed-sync-status' AND used_at IS NULL AND created_at<=?3 AND expires_at>?3 RETURNING *").bind(t.tokenId,digestToHex(await digestSecret(t.secret)),now).first();
   if(!row)return;
   const key=await this.db.prepare('SELECT k.public_jwk,k.revoked_at,k.generation AS key_generation,s.generation AS account_generation FROM seed_sync_keys k JOIN account_security s ON s.owner_id=k.owner_id WHERE k.key_id=?1').bind(row.key_id).first();
   if(!key)return;
   if(!await verifySeedSyncProof({jwk:JSON.parse(key.public_jwk),purpose:'seed-sync-status',challenge:{keyId:row.key_id,challenge:row.nonce,expiresAt:row.expires_at},signature,now}))return;
   const state=key.revoked_at!=null?'key-revoked':key.key_generation!==key.account_generation?'generation-changed':'active';
   if(state!=='active')await this.#event(row.owner_id,row.key_id,'denied',state);
   return {state};
  }catch{return;}
 }
 // Own-install revoke (sign-out or disable while online): authenticated by the key itself (signed one-use purpose) plus the owner's live android session.
 // The reason is always 'disabled', derived from this path. Revoking ANOTHER install's key is only done by the existing verified remote session-revoke
 // (recovery-controls), which calls the same SQL; there is no session-only revoke of other keys.
 async revokeBegin({user,keyId}){
  try{const c=await this.#beginSigned('seed-sync-revoke',{user,keyId,epoch:0});
   return c?{token:c.token,challenge:{ownerId:user.ownerId,keyId,deviceId:user.deviceId,generation:user.generation,challenge:c.nonce,expiresAt:c.expiresAt}}:undefined;}catch{return;}
 }
 async revokeFinish({user,token,signature}){
  try{
   const f=await this.#finishSigned('seed-sync-revoke',{user,token,signature},r=>({ownerId:r.owner_id,keyId:r.key_id,deviceId:r.device_id,generation:r.generation,challenge:r.nonce,expiresAt:r.expires_at}),true);
   if(!f)return;if(f.error==='key-revoked')return {revoked:true};if(f.error)return f;
   const r=await this.db.prepare('UPDATE seed_sync_keys SET revoked_at=?1,revoked_reason=\'disabled\' WHERE key_id=?2 AND owner_id=?3 AND revoked_at IS NULL').bind(this.now(),f.row.key_id,user.ownerId).run();
   if(r.meta.changes>=1)await this.#event(user.ownerId,f.row.key_id,'revoked','disabled');
   return {revoked:true};
  }catch{return;}
 }
 // Offline setup finished: the install published the whole set it was served in one atomic save, so the server can
 // answer "works offline" for this key from now on. Key-signed like every other write (a live session alone cannot
 // claim it), one use per challenge, and idempotent afterwards: the first time is kept, a revoked key or a changed
 // generation sets nothing, and the flag only ever moves forward until the key itself is revoked.
 async readyBegin({user,keyId}){
  try{const c=await this.#beginSigned('seed-sync-ready',{user,keyId,epoch:0});
   return c?{token:c.token,challenge:{ownerId:user.ownerId,keyId,deviceId:user.deviceId,generation:user.generation,challenge:c.nonce,expiresAt:c.expiresAt}}:undefined;}catch{return;}
 }
 async readyFinish({user,token,signature}){
  try{
   const f=await this.#finishSigned('seed-sync-ready',{user,token,signature},r=>({ownerId:r.owner_id,keyId:r.key_id,deviceId:r.device_id,generation:r.generation,challenge:r.nonce,expiresAt:r.expires_at}));
   if(!f)return;if(f.error)return f;
   const marked=await this.db.prepare('UPDATE seed_sync_keys SET seeds_ready_at=?1 WHERE key_id=?2 AND owner_id=?3 AND generation=?4 AND revoked_at IS NULL AND seeds_ready_at IS NULL').bind(this.now(),f.row.key_id,user.ownerId,f.row.generation).run();
   const row=await this.db.prepare('SELECT seeds_ready_at FROM seed_sync_keys WHERE key_id=?1 AND owner_id=?2').bind(f.row.key_id,user.ownerId).first();
   if(!row||row.seeds_ready_at==null)return;
   if(marked.meta.changes>=1)await this.#event(user.ownerId,f.row.key_id,'ready');
   return {ready:true,seedsReadyAt:row.seeds_ready_at};
  }catch{return;}
 }
 // The caller needs a live Android session for the same owner, but cannot
 // select authority through it: the old enrollment's key must have signed
 // this exact immutable tuple before it was erased locally.
 async reportDisabled({user,keyId,installId,generation,signature}){
  try{
   if(!keyIdOk(keyId)||!installOk(installId)||!epochOk(generation)||!Number.isSafeInteger(user.expiresAt))return;
   const row=await this.db.prepare('SELECT public_jwk FROM seed_sync_keys WHERE key_id=?1 AND owner_id=?2 AND install_id=?3 AND generation=?4').bind(keyId,user.ownerId,installId,generation).first();
   if(!row||!await verifySeedSyncDisableNotice({jwk:JSON.parse(row.public_jwk),notice:{ownerId:user.ownerId,keyId,installId,generation},signature}))return;
   const now=this.now(),guard=`key_id=?2 AND owner_id=?3 AND install_id=?4 AND generation=?5 AND public_jwk=?6 AND ?9>?1 AND ${SESSION('?7','?3','?8','?1')}`;
   const args=[now,keyId,user.ownerId,installId,generation,row.public_jwk,user.deviceId,user.generation,user.expiresAt];
   const [updated,confirmed]=await this.db.batch([
    this.db.prepare(`UPDATE seed_sync_keys SET revoked_at=?1,revoked_reason='disabled' WHERE ${guard} AND revoked_at IS NULL`).bind(...args),
    this.db.prepare(`SELECT key_id, install_id, generation FROM seed_sync_keys WHERE ${guard} AND revoked_at IS NOT NULL`).bind(...args),
   ]);
   const retired=confirmed.results?.[0];
   if(!retired)return;
   if(updated.meta.changes===1)await this.#event(user.ownerId,keyId,'revoked','disabled');
   return {state:'retired',keyId:retired.key_id,installId:retired.install_id,generation:retired.generation};
  }catch{return;}
 }
 async listKeys({user}){
  try{
   const rows=(await this.db.prepare(`SELECT key_id,install_id,created_at,last_used_at,revoked_at,revoked_reason FROM seed_sync_keys WHERE owner_id=?1 AND ${SESSION('?2','?1','?3','?4')} ORDER BY created_at DESC LIMIT 50`).bind(user.ownerId,user.deviceId,user.generation,this.now()).all()).results;
   return {keys:rows.map(r=>({keyId:r.key_id,installId:r.install_id,createdAt:r.created_at,lastUsedAt:r.last_used_at,revokedAt:r.revoked_at,reason:r.revoked_reason}))};
  }catch{return;}
 }
 async metadataPending(){return (await this.db.prepare('SELECT count(*) n FROM totp_seeds WHERE algorithm IS NULL OR digits IS NULL OR period IS NULL OR seed_bytes IS NULL').first()).n;}

 // Internal (security events, generation handling): revoke without a user session.
 async revoke({ownerId,keyId,reason='remote'}){
  const r=await this.db.prepare('UPDATE seed_sync_keys SET revoked_at=?1,revoked_reason=?4 WHERE key_id=?2 AND owner_id=?3 AND revoked_at IS NULL').bind(this.now(),keyId,ownerId,reason).run();
  if(r.meta.changes>=1)await this.#event(ownerId,keyId,'revoked',reason);
  return r.meta.changes>=1;
 }
 // One-time or periodic maintenance (run until metadataPending() is 0 BEFORE mounting; the update bumps the owner revision via trigger): fill non-secret metadata for rows written before this migration (bounded, decrypts in memory).
 async backfillMetadata({limit=20}={}){
  const rows=(await this.db.prepare('SELECT owner_id,entry_id,envelope FROM totp_seeds WHERE algorithm IS NULL OR digits IS NULL OR period IS NULL OR seed_bytes IS NULL LIMIT ?1').bind(Math.min(Math.max(1,limit),50)).all()).results;
  let done=0;
  for(const r of rows){
   let secret;
   try{
    const p=JSON.parse(await this.cipher.decrypt(JSON.parse(r.envelope),{ownerId:r.owner_id,entryId:r.entry_id}));
    secret=base64urlDecode(p.secret,Math.floor(p.secret.length*6/8));
    if(!secret)continue;
    const u=await this.db.prepare('UPDATE totp_seeds SET algorithm=?3,digits=?4,period=?5,seed_bytes=?6 WHERE owner_id=?1 AND entry_id=?2 AND envelope=?7').bind(r.owner_id,r.entry_id,p.algorithm,p.digits,p.period,secret.length,r.envelope).run();
    if(u.meta.changes>=1)done++;
   }catch{/* leave pending */}finally{secret?.fill(0);}
  }
  return done;
 }
}
