// Internal persistent-session store. No cookie, CORS or token exchange endpoint.
// Only this server may pass results of cryptographic verification to issue().
import {protectionGuard} from './extra-verification.js';
import {UNKNOWN_PLATFORM,platformStatements} from './platform-report.js';
import {SESSION_METHOD_JOIN_DELEGATED as MJ,SESSION_METHOD_ACTIVE_DELEGATED as MA,proofMethod,methodInsert} from './session-method.js';
import { generateAccessToken, parseAccessToken, digestSecret, digestToHex } from './tokens.js';
// Storage safety ceilings are checked inside the write, not a racy preflight.
const MAX_DEVICES=50,MAX_ACCESS=64,MAX_REFRESH=10000;
const IDLE=30*24*60*60*1000,ACCESS=15*60*1000,PROOF=120_000,GRACE=10_000;
async function tokenDigest(token) { const p=parseAccessToken(token);return p?{id:p.tokenId,digest:digestToHex(await digestSecret(p.secret))}:undefined; }
async function freshHandle() { const h=generateAccessToken();return {...h,digest:digestToHex(await digestSecret(h.secret))}; }
const ACTIVE=`d.revoked_at IS NULL AND d.created_at <= ?3 AND d.expires_at > ?3 AND ${MA} AND s.generation=d.generation`;
export class DeviceSessionService {
  constructor(db,{clock=Date.now}={}){this.db=db;this.clock=clock;}
  now(){const n=this.clock();if(!Number.isSafeInteger(n)||n<0)throw new TypeError('Valid instant required');return n;}
  async issue({proof,clientKind,browserBindingDigest=null}) {
    if(browserBindingDigest!==null&&(clientKind!=='web'||!/^([a-f0-9]{64})$/.test(browserBindingDigest)))return undefined;
    const method=proofMethod(proof);
    let now=this.now();
    if(!['web','android','extension'].includes(clientKind)||!proof||proof.purpose!=='authenticate'||!Number.isSafeInteger(proof.verifiedAt)||proof.verifiedAt>now||now-proof.verifiedAt>=PROOF||!Number.isSafeInteger(proof.generation)||typeof proof.ownerId!=='string'||!method)return undefined;
    const ins=methodInsert({cred:'?3',iss:'?9',sub:'?10',owner:'?2',gen:'?4'});
    const deviceId=crypto.randomUUID(),refresh=await freshHandle(),access=await freshHandle();
    now=this.now();
    if(proof.verifiedAt>now||now-proof.verifiedAt>=PROOF)return undefined;
    // The final write checks generation and revocation, closing the race after
    // signature verification. Child inserts require that exact device row.
    await this.db.batch([
      this.db.prepare(`INSERT INTO device_sessions (device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at,browser_binding_digest) SELECT ?1,?2,?3,${ins.providerColumn},?4,?5,?6,?6,?7,?8 WHERE (SELECT count(*) FROM device_sessions WHERE owner_id=?2 AND revoked_at IS NULL AND expires_at>?6)<${MAX_DEVICES} AND NOT EXISTS (SELECT 1 FROM browser_logout_bindings WHERE binding_digest=?8 AND expires_at>?6) AND ${ins.guard} AND (?3 IS NOT NULL OR NOT EXISTS(SELECT 1 FROM new_device_verification v WHERE v.owner_id=?2))`).bind(deviceId,proof.ownerId,method.credentialId,proof.generation,clientKind,now,now+IDLE,browserBindingDigest,method.issuer,method.subject),
      this.db.prepare('INSERT INTO device_refresh_handles (handle_id,secret_digest,device_id,created_at) SELECT ?1,?2,?3,?4 WHERE EXISTS (SELECT 1 FROM device_sessions WHERE device_id=?3)').bind(refresh.tokenId,refresh.digest,deviceId,now),
      this.db.prepare('INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS (SELECT 1 FROM device_sessions WHERE device_id=?3)').bind(access.tokenId,access.digest,deviceId,now,now+ACCESS),
    ]);
    const row=await this.db.prepare('SELECT device_id FROM device_sessions WHERE device_id=?1').bind(deviceId).first();
    return row?{deviceId,refresh:refresh.token,access:access.token,accessExpiresAt:now+ACCESS,refreshExpiresAt:now+IDLE}:undefined;
  }
  // Login completion commits the new device and its PKCE exchange together.
  // A prior refresh is authority only for retiring that same owner's web device.
  // No refresh material or prior device id comes from the app request body.
  async issueBrowserLogin({proof,browserBindingDigest,priorRefresh,challenge,redirectUri,deadline,protection,platform=UNKNOWN_PLATFORM}) {
    const redirect='https://otpanda.github.io/app/';
    if(!Number.isSafeInteger(deadline)||redirectUri!==redirect||typeof challenge!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(challenge)||!/^[a-f0-9]{64}$/.test(browserBindingDigest??''))return undefined;
    const method=proofMethod(proof);
    let now=this.now();
    if(!proof||proof.purpose!=='authenticate'||!Number.isSafeInteger(proof.verifiedAt)||proof.verifiedAt>now||(now-proof.verifiedAt>=PROOF&&!(method?.credentialId===null&&protection?.pending))||!Number.isSafeInteger(proof.generation)||typeof proof.ownerId!=='string'||!method)return undefined;
    const old=await tokenDigest(priorRefresh);
    // Repeated identically by cap accounting and retirement inside one batch.
    // Ineligible prior material is ignored, never rotated or replay-consumed.
    const priorSql=`SELECT d.device_id FROM device_refresh_handles r JOIN device_sessions d ON d.device_id=r.device_id ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE r.handle_id=?8 AND r.secret_digest=?9 AND r.used_at IS NULL AND r.created_at<=?5 AND d.owner_id=?2 AND d.generation=?4 AND d.client_kind='web' AND d.revoked_at IS NULL AND d.created_at<=?5 AND d.expires_at>?5 AND ${MA} AND s.generation=d.generation`;
    const ins=methodInsert({cred:'?3',iss:'?10',sub:'?11',owner:'?2',gen:'?4'});
    // Extra new-device verification applies to Google logins only (passkey login
    // is itself strong). Opt-in is read inside the insert, so a toggle change
    // after proof cannot be raced. recognition/pending only satisfy the guard.
    const prot=protection??{},rec=prot.recognition,pend=prot.pending,fresher=prot.newRecognition;
    if((rec&&(typeof rec.id!=='string'||!/^[a-f0-9]{64}$/.test(rec.digest??'')))||(pend&&(typeof pend.id!=='string'||!/^[a-f0-9]{64}$/.test(pend.digest??'')))||(fresher&&(typeof fresher.id!=='string'||!/^[a-f0-9]{64}$/.test(fresher.digest??''))))return undefined;
    const gate=`AND (?3 IS NOT NULL OR ${protectionGuard({owner:'?2',gen:'?4',link:ins.providerColumn,recId:'?12',recDigest:'?13',pendId:'?14',pendDigest:'?15',challenge:'?16',binding:'?7',now:'?5',requirePending:now-proof.verifiedAt>=PROOF})})`;
    const deviceId=crypto.randomUUID(),refresh=await freshHandle(),access=await freshHandle(),exchange=await freshHandle();
    // The fresh sample immediately before batch construction is the commit
    // freshness boundary. After atomic commit, response delay is not rollback.
    now=this.now();
    if(proof.verifiedAt>now||(now-proof.verifiedAt>=PROOF&&!(method.credentialId===null&&protection?.pending))||now>=deadline)return undefined;
    // Cap accounting and retirement share the exact eligibility predicate.
    // A rotated/logged-out prior simply provides no capacity discount.
    const results=await this.db.batch([
      this.db.prepare(`INSERT INTO device_sessions (device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at,browser_binding_digest) SELECT ?1,?2,?3,${ins.providerColumn},?4,'web',?5,?5,?6,?7 WHERE (SELECT count(*) FROM device_sessions WHERE owner_id=?2 AND revoked_at IS NULL AND expires_at>?5 AND device_id NOT IN (${priorSql}))<${MAX_DEVICES} AND NOT EXISTS (SELECT 1 FROM browser_logout_bindings WHERE binding_digest=?7 AND expires_at>?5) AND ${ins.guard} ${gate}`).bind(deviceId,proof.ownerId,method.credentialId,proof.generation,now,now+IDLE,browserBindingDigest,old?.id??'',old?.digest??'',method.issuer,method.subject,rec?.id??null,rec?.digest??null,pend?.id??null,pend?.digest??null,challenge),
      this.db.prepare('INSERT INTO device_refresh_handles (handle_id,secret_digest,device_id,created_at) SELECT ?1,?2,?3,?4 WHERE EXISTS (SELECT 1 FROM device_sessions WHERE device_id=?3)').bind(refresh.tokenId,refresh.digest,deviceId,now),
      this.db.prepare('INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS (SELECT 1 FROM device_sessions WHERE device_id=?3)').bind(access.tokenId,access.digest,deviceId,now,now+ACCESS),
      this.db.prepare('INSERT INTO browser_exchanges (exchange_id,secret_digest,device_id,challenge,redirect_uri,created_at,expires_at) SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE EXISTS (SELECT 1 FROM device_sessions WHERE device_id=?3)').bind(exchange.tokenId,exchange.digest,deviceId,challenge,redirect,now,now+60000),
      this.db.prepare(`UPDATE device_sessions SET revoked_at=?5 WHERE device_id IN (${priorSql}) AND EXISTS (SELECT 1 FROM browser_exchanges WHERE exchange_id=?10 AND device_id=?1) AND EXISTS (SELECT 1 FROM device_refresh_handles WHERE device_id=?1) AND EXISTS (SELECT 1 FROM device_access_handles WHERE device_id=?1)`).bind(deviceId,proof.ownerId,method.credentialId,proof.generation,now,now+IDLE,browserBindingDigest,old?.id??'',old?.digest??'',exchange.tokenId),
      // Consume the approval and record recognition in the same transaction.
      // Both require the exact new device row; a replayed approval changes 0.
      this.db.prepare('UPDATE pending_logins SET consumed_at=?2 WHERE pending_id=?1 AND secret_digest=?3 AND consumed_at IS NULL AND approved_at IS NOT NULL AND EXISTS (SELECT 1 FROM device_sessions WHERE device_id=?4)').bind(pend?.id??'',now,pend?.digest??'',deviceId),
      this.db.prepare('INSERT INTO recognized_browsers (recognition_id,secret_digest,owner_id,provider_identity_id,generation,created_at) SELECT ?1,?2,d.owner_id,NULL,d.generation,?4 FROM device_sessions d WHERE length(?1)>0 AND d.device_id=?3').bind(fresher?.id??'',fresher?.digest??'',deviceId,now),
      // The self-declared platform report, best effort at the END: the result checks above are positional.
      ...platformStatements(this.db,deviceId,platform),
    ]);
    const needsConsume=!!pend,needsRec=!!fresher&&method.credentialId===null;
    if(results.slice(0,4).some(r=>r/*exact-count-ok*/.meta.changes!==1)||(needsConsume&&results[5].meta.changes<1)||(needsRec&&results[6].meta.changes!==1)) {
      // Guarded insert denial is a no-op. An unexpected child no-op must not
      // leave a usable provisional device; retirement also requires children.
      if(results[0]/*exact-count-ok*/.meta.changes===1)await this.revoke({ownerId:proof.ownerId,deviceId});
      return undefined;
    }
    return {deviceId,refresh:refresh.token,refreshExpiresAt:now+IDLE,code:exchange.token,...(fresher&&results[6].meta.changes===1?{recognition:fresher.token}:{})};
  }
  async authenticate(token){
    const t=await tokenDigest(token);if(!t)return undefined;const now=this.now();
    const row=await this.db.prepare(`SELECT d.owner_id,d.device_id,d.generation,d.client_kind,a.expires_at,CASE WHEN d.credential_id IS NULL THEN 'google' ELSE 'passkey' END AS auth_method FROM device_access_handles a JOIN device_sessions d ON d.device_id=a.device_id ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE a.handle_id=?1 AND a.secret_digest=?2 AND a.created_at<=?3 AND a.expires_at>?3 AND ${ACTIVE}`).bind(t.id,t.digest,now).first();
    return row?{ownerId:row.owner_id,deviceId:row.device_id,generation:row.generation,clientKind:row.client_kind,expiresAt:row.expires_at,authMethod:row.auth_method}:undefined;
  }
  // OAuth callback identity check only (Gmail source connect). Never consumes, rotates or extends a refresh handle and never mints access material.
  async inspectBrowserRefresh(token){
    const t=await tokenDigest(token);if(!t)return undefined;const now=this.now();
    const row=await this.db.prepare(`SELECT d.owner_id,d.device_id,d.generation FROM device_refresh_handles r JOIN device_sessions d ON d.device_id=r.device_id ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE r.handle_id=?1 AND r.secret_digest=?2 AND r.used_at IS NULL AND r.created_at<=?3 AND d.client_kind='web' AND ${ACTIVE}`).bind(t.id,t.digest,now).first();
    return row?{ownerId:row.owner_id,deviceId:row.device_id,generation:row.generation}:undefined;
  }
  async rotate(token,{clientKind}={}){
    const t=await tokenDigest(token);if(!t)return {status:'denied'};let now=this.now();
    const row=await this.db.prepare(`SELECT r.used_at,d.device_id,d.owner_id,d.generation,d.client_kind FROM device_refresh_handles r JOIN device_sessions d ON d.device_id=r.device_id ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE r.handle_id=?1 AND r.secret_digest=?2 AND r.created_at<=?3 AND ${ACTIVE}`).bind(t.id,t.digest,now).first();
    if(!row||(clientKind!==undefined&&row.client_kind!==clientKind))return {status:'denied'};
    if(row.used_at!==null){
      if(now-row.used_at<=GRACE)return {status:'retry'};
      await this.db.prepare('UPDATE device_sessions SET revoked_at=?1 WHERE device_id=?2 AND revoked_at IS NULL').bind(now,row.device_id).run();return {status:'denied'};
    }
    const next=await freshHandle(),access=await freshHandle();
    now=this.now();
    // A random successor handle is the transaction's unique winner marker.
    // INSERT..SELECT only wins while the parent handle is unused and active.
    const results=await this.db.batch([
      this.db.prepare(`INSERT INTO device_refresh_handles (handle_id,secret_digest,device_id,created_at) SELECT ?4,?5,d.device_id,?3 FROM device_refresh_handles r JOIN device_sessions d ON d.device_id=r.device_id ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE r.handle_id=?1 AND r.secret_digest=?2 AND r.used_at IS NULL AND (SELECT count(*) FROM device_refresh_handles WHERE device_id=d.device_id)<${MAX_REFRESH} AND (SELECT count(*) FROM device_access_handles WHERE device_id=d.device_id AND expires_at>?3)<${MAX_ACCESS} AND ${ACTIVE}`).bind(t.id,t.digest,now,next.tokenId,next.digest),
      this.db.prepare('UPDATE device_refresh_handles SET used_at=?1 WHERE handle_id=?2 AND used_at IS NULL AND EXISTS (SELECT 1 FROM device_refresh_handles WHERE handle_id=?3)').bind(now,t.id,next.tokenId),
      this.db.prepare('UPDATE device_sessions SET last_used_at=?1,expires_at=?2 WHERE device_id=?3 AND EXISTS (SELECT 1 FROM device_refresh_handles WHERE handle_id=?4)').bind(now,now+IDLE,row.device_id,next.tokenId),
      this.db.prepare('INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,?3,?4,?5 WHERE EXISTS (SELECT 1 FROM device_refresh_handles WHERE handle_id=?6)').bind(access.tokenId,access.digest,row.device_id,now,now+ACCESS,next.tokenId),
    ]);
    if(results[0]/*exact-count-ok*/.meta.changes!==1)return {status:'retry'};
    return {status:'rotated',deviceId:row.device_id,refresh:next.token,access:access.token,accessExpiresAt:now+ACCESS,refreshExpiresAt:now+IDLE};
  }
  // Own-session logout for a phone-delegated web session (no cookie, no browser binding). The device comes from the
  // verified bearer, never from the request. Atomic: revoke the device and its seed-sync key together. Every other
  // writer (authenticate, rotate, renew, resume, exchange) re-checks revoked_at inside its own write.
  async logoutDelegated(token){
    const auth=await this.authenticate(token);if(!auth||auth.clientKind!=='web')return false;
    const now=this.now();
    const results=await this.db.batch([
      this.db.prepare("UPDATE device_sessions SET revoked_at=?1 WHERE device_id=?2 AND owner_id=?3 AND client_kind='web' AND delegation_id IS NOT NULL AND revoked_at IS NULL").bind(now,auth.deviceId,auth.ownerId),
      this.db.prepare("UPDATE seed_sync_keys SET revoked_at=?1,revoked_reason='remote' WHERE last_device_id=?2 AND owner_id=?3 AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?2 AND owner_id=?3 AND revoked_at=?1 AND delegation_id IS NOT NULL)").bind(now,auth.deviceId,auth.ownerId),
    ]);
    // One device row by primary key; the revoke trigger's outbox write can inflate the change count, so test >=1 (as revoke() does).
    return results[0].meta.changes>=1;
  }
  async logoutBrowser(refresh,browserBindingDigest=null) {
    if(browserBindingDigest!==null&&!/^[a-f0-9]{64}$/.test(browserBindingDigest))throw new TypeError('Invalid browser binding');
    const t=await tokenDigest(refresh),now=this.now();
    // The tombstone and revocation share a transaction with device issuance.
    // Either completion loses to the tombstone, or this revokes its device.
    const results=await this.db.batch([
      this.db.prepare('INSERT INTO browser_logout_bindings (binding_digest,expires_at) SELECT ?1,?2 WHERE ?1 IS NOT NULL ON CONFLICT(binding_digest) DO UPDATE SET expires_at=excluded.expires_at').bind(browserBindingDigest,now+300000),
      this.db.prepare(`UPDATE device_sessions SET revoked_at=?3 WHERE revoked_at IS NULL AND client_kind='web' AND (browser_binding_digest=?4 OR device_id IN (SELECT device_id FROM device_refresh_handles WHERE handle_id=?1 AND secret_digest=?2 AND created_at<=?3))`).bind(t?.id??'',t?.digest??'',now,browserBindingDigest),
    ]);
    return results[1].meta.changes>0;
  }
  async cleanup({limit=100}={}){
    if(!Number.isSafeInteger(limit)||limit<1||limit>500)throw new TypeError('Bounded cleanup required');const now=this.now();
    // Old spent handles beyond the inactivity window may be forgotten. Replay
    // then denies generically rather than revoking an otherwise active device.
    const results=await this.db.batch([
      this.db.prepare('DELETE FROM device_access_handles WHERE handle_id IN (SELECT handle_id FROM device_access_handles WHERE expires_at<=?1 ORDER BY expires_at LIMIT ?2)').bind(now,limit),
      this.db.prepare('DELETE FROM device_refresh_handles WHERE handle_id IN (SELECT handle_id FROM device_refresh_handles WHERE used_at IS NOT NULL AND used_at<=?1 ORDER BY used_at LIMIT ?2)').bind(now-IDLE,limit),
      this.db.prepare('DELETE FROM device_sessions WHERE device_id IN (SELECT device_id FROM device_sessions WHERE expires_at<=?1 OR revoked_at IS NOT NULL ORDER BY expires_at LIMIT ?2)').bind(now,limit),
    ]);return results.map(r=>r.meta.changes);
  }
  async revoke({ownerId,deviceId}){const r=await this.db.prepare('UPDATE device_sessions SET revoked_at=?1 WHERE owner_id=?2 AND device_id=?3 AND revoked_at IS NULL').bind(this.now(),ownerId,deviceId).run();return r.meta.changes>=1;}
  async revokeAll(ownerId){const r=await this.db.prepare('UPDATE device_sessions SET revoked_at=?1 WHERE owner_id=?2 AND revoked_at IS NULL RETURNING device_id').bind(this.now(),ownerId).all();return r.results.length;}
  }
export const ACCESS_TTL_MS=ACCESS;
