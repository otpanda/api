// Internal PKCE exchange storage, not a mounted restoration/callback endpoint.
// The HTTP boundary must establish first-party refresh-cookie authority before
// mint(), validate exact Origin on exchange(), rate-limit and clean callback URL.
import { generateAccessToken, parseAccessToken, digestSecret, digestToHex, base64urlEncode } from './tokens.js';
import {importRenewalKey,firstPartyExpiresAt,MAX_LINEAGES} from './access-renewal.js';
import {SESSION_METHOD_JOIN_DELEGATED as MJ,SESSION_METHOD_ACTIVE_DELEGATED as MA} from './session-method.js';
const MAX_EXCHANGES=32,MAX_ACCESS=64;
const TTL=60_000,ACCESS=900_000,LEGACY_ACCESS=300_000;
const ACTIVE=`d.revoked_at IS NULL AND d.created_at<=?3 AND d.expires_at>?3 AND ${MA} AND s.generation=d.generation AND d.client_kind='web'`;
const CHALLENGE=/^[A-Za-z0-9_-]{43}$/;
const VERIFIER=/^[A-Za-z0-9._~-]{43,128}$/;
async function digest(token){const p=parseAccessToken(token);return p?{id:p.tokenId,hash:digestToHex(await digestSecret(p.secret))}:undefined;}
export async function pkceChallenge(verifier){if(typeof verifier!=='string'||!VERIFIER.test(verifier))return undefined;return base64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier))));}
const sealContext=(exchangeId,receivedAt,expiresAt)=>({ownerId:'phone-exchange',recordId:exchangeId,serviceId:'phone-exchange-outcome-v1',receivedAt,expiresAt});
// Named-placeholder helper: renumbers :name tokens to contiguous ?N so each statement binds exactly what it uses.
function q(db,sql,vals){const names=[];const text=sql.replace(/:([a-zA-Z]+)/g,(_,n)=>{let i=names.indexOf(n);if(i<0){names.push(n);i=names.length-1;}return '?'+(i+1);});return db.prepare(text).bind(...names.map(n=>vals[n]));}
export class BrowserExchangeService {
  constructor(db,{redirectUri,clock=Date.now,loadCipher=null}={}){this.loadCipher=loadCipher;
    // Configuration, never request-selected. Only the canonical app callback.
    if(redirectUri!=='https://otpanda.github.io/app/')throw new TypeError('Approved exact browser redirect required');
    this.db=db;this.redirectUri=redirectUri;this.clock=clock;
  }
  now(){const n=this.clock();if(!Number.isSafeInteger(n)||n<0)throw new TypeError('Valid instant required');return n;}
  async mint({deviceId,challenge,redirectUri}){
    if(typeof deviceId!=='string'||typeof challenge!=='string'||!CHALLENGE.test(challenge)||redirectUri!==this.redirectUri)return undefined;
    const secret=generateAccessToken(),hash=digestToHex(await digestSecret(secret.secret)),now=this.now();
    const result=await this.db.prepare(`INSERT INTO browser_exchanges (exchange_id,secret_digest,device_id,challenge,redirect_uri,created_at,expires_at) SELECT ?1,?2,d.device_id,?4,?5,?3,?6 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?7 AND (SELECT count(*) FROM browser_exchanges WHERE device_id=d.device_id AND expires_at>?3)<${MAX_EXCHANGES} AND ${ACTIVE}`)
      .bind(secret.tokenId,hash,now,challenge,redirectUri,now+TTL,deviceId).run();
    return result.meta.changes===1?{code:secret.token,expiresAt:now+TTL}:undefined;
  }
  // renewalKey is optional (capability fallback). It is validated BEFORE the code is claimed so a
  // malformed key cannot burn a legitimate code, and it can be bound nowhere else.
  async exchange({code,verifier,redirectUri,renewalKey,accessMs}){
    const W_=accessMs===ACCESS?ACCESS:LEGACY_ACCESS;
    if(redirectUri!==this.redirectUri)return undefined;
    if(renewalKey!==undefined&&!await importRenewalKey(renewalKey))return undefined;
    const c=await digest(code),challenge=await pkceChallenge(verifier);if(!c||!challenge)return undefined;
    const now=this.now();
    if(this.loadCipher){const phone=await this.#phone({c,challenge,redirectUri,renewalKey,now,W_});if(phone!==null)return phone;}
    // A wrong PKCE/redirect cannot consume another tab's legitimate code. A
    // correctly bound code is consumed even if security checks later deny.
    const claimed=await this.db.prepare('DELETE FROM browser_exchanges WHERE exchange_id=?1 AND secret_digest=?2 AND challenge=?3 AND redirect_uri=?4 AND created_at<=?5 AND expires_at>?5 RETURNING device_id,expires_at').bind(c.id,c.hash,challenge,redirectUri,now).first();
    if(!claimed)return undefined;
    const access=generateAccessToken(),hash=digestToHex(await digestSecret(access.secret)),completed=this.now();
    if(completed<now||completed>=claimed.expires_at)return undefined;
    const guard=`(SELECT count(*) FROM device_access_handles WHERE device_id=d.device_id AND expires_at>?3)<${MAX_ACCESS} AND ${ACTIVE}`;
    if(renewalKey===undefined){
    const result=await this.db.prepare(`INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at) SELECT ?1,?2,d.device_id,?3,?4 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?5 AND ${guard}`)
      .bind(access.tokenId,hash,completed,completed+W_,claimed.device_id).run();
    return result.meta.changes===1?{access:access.token,accessExpiresAt:completed+W_}:undefined;
    }
    // The lineage and its first handle commit together or not at all (same guards).
    const lineage=generateAccessToken().tokenId;
    const results=await this.db.batch([
      this.db.prepare(`DELETE FROM access_lineages WHERE lineage_id IN (SELECT lineage_id FROM access_lineages WHERE device_id=?1 ORDER BY created_at DESC,rowid DESC LIMIT -1 OFFSET ${MAX_LINEAGES-1}) AND EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?1 AND ${ACTIVE.replaceAll('?3','?2')})`).bind(claimed.device_id,completed),
      this.db.prepare(`INSERT INTO access_lineages (lineage_id,device_id,public_key,created_at,head_handle_id,last_renewed_at) SELECT ?1,d.device_id,?2,?3,?6,?3 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?5 AND ${guard}`).bind(lineage,renewalKey,completed,completed+W_,claimed.device_id,access.tokenId),
      this.db.prepare(`INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at,lineage_id) SELECT ?1,?2,d.device_id,?3,?4,?6 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?5 AND EXISTS(SELECT 1 FROM access_lineages WHERE lineage_id=?6 AND device_id=d.device_id) AND ${guard}`).bind(access.tokenId,hash,completed,completed+W_,claimed.device_id,lineage),
    ]);
    if(results[2].meta.changes!==1){await this.db.prepare('DELETE FROM access_lineages WHERE lineage_id=?1').bind(lineage).run();return undefined;}
    const fp=await firstPartyExpiresAt(this.db,claimed.device_id);
    return {access:access.token,accessExpiresAt:completed+W_,renewal:{lineageId:lineage,handleId:access.tokenId,serverTime:completed,...(fp===undefined?{}:{firstPartyExpiresAt:fp})}};
  }

  // Phone-delegated sessions only (device_sessions.delegation_id set). Every other exchange is the unchanged
  // one-use path above. Returns null when this code is not a phone-delegated one (caller continues).
  // Redeem is ONE transaction: lineage + handle + sealed exact-match outcome + durable redeemed marker +
  // consume. Any failed guard rolls the whole batch back and leaves the code intact. A later identical
  // request (same code, PKCE verifier, redirect, renewal key) inside the deadline replays the SAME chain
  // while the session, delegation and unrotated head handle are still live; any drift returns undefined.
  async #phone({c,challenge,redirectUri,renewalKey,now,W_}){
    const replay=await this.db.prepare('SELECT delegation_id,device_id,secret_digest,challenge,redirect_uri,renewal_key,head_handle_id,sealed_outcome,created_at,expires_at FROM phone_exchange_outcomes WHERE exchange_id=?1').bind(c.id).first();
    if(replay)return this.#replay({row:replay,c,challenge,redirectUri,renewalKey,now,exchangeId:c.id});
    const live=await this.db.prepare('SELECT s.delegation_id,x.device_id,x.expires_at FROM browser_exchanges x JOIN device_sessions s ON s.device_id=x.device_id WHERE x.exchange_id=?1 AND x.secret_digest=?2').bind(c.id,c.hash).first();
    if(!live||!live.delegation_id)return null;
    // The renewal key is part of the exact binding; a phone redeem without one is refused WITHOUT spending the code.
    if(renewalKey===undefined)return undefined;
    const cipher=await this.loadCipher().catch(()=>null);if(!cipher)return undefined;
    const req=await this.db.prepare('SELECT r.expires_at FROM phone_signin_delegations g JOIN phone_signin_requests r ON r.request_id=g.request_id WHERE g.delegation_id=?1').bind(live.delegation_id).first();
    const access=generateAccessToken(),hash=digestToHex(await digestSecret(access.secret)),lineage=generateAccessToken().tokenId,completed=this.now();
    if(completed<now||completed>=live.expires_at)return undefined;
    if(!Number.isSafeInteger(req?.expires_at)||completed>=req.expires_at)return undefined;
    const outcomeExpires=req.expires_at;
    const fp=await firstPartyExpiresAt(this.db,live.device_id);
    const outcome={access:access.token,accessExpiresAt:completed+W_,renewal:{lineageId:lineage,handleId:access.tokenId,serverTime:completed,...(fp===undefined?{}:{firstPartyExpiresAt:fp})}};
    const sealed=JSON.stringify(await cipher.encrypt(JSON.stringify(outcome),sealContext(c.id,completed,outcomeExpires)));
    const v={lin:lineage,key:renewalKey,now:completed,accExp:completed+W_,dev:live.device_id,hid:access.tokenId,ahash:hash,ex:c.id,exh:c.hash,ch:challenge,ru:redirectUri,del:live.delegation_id,sealed,oexp:outcomeExpires};
    const exg='EXISTS(SELECT 1 FROM browser_exchanges x WHERE x.exchange_id=:ex AND x.secret_digest=:exh AND x.challenge=:ch AND x.redirect_uri=:ru AND x.created_at<=:now AND x.expires_at>:now)';
    const dg='EXISTS(SELECT 1 FROM phone_signin_delegations g WHERE g.delegation_id=:del AND g.revoked_at IS NULL)';
    const guard=`(SELECT count(*) FROM device_access_handles WHERE device_id=d.device_id AND expires_at>:now)<${MAX_ACCESS} AND ${ACTIVE.replaceAll('?3',':now')}`;
    const stmts=[
      q(this.db,`INSERT INTO access_lineages (lineage_id,device_id,public_key,created_at,head_handle_id,last_renewed_at) SELECT :lin,d.device_id,:key,:now,:hid,:now FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=:dev AND ${guard} AND ${exg} AND ${dg}`,v),
      q(this.db,`INSERT INTO device_access_handles (handle_id,secret_digest,device_id,created_at,expires_at,lineage_id) SELECT :hid,:ahash,d.device_id,:now,:accExp,:lin FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=:dev AND EXISTS(SELECT 1 FROM access_lineages WHERE lineage_id=:lin AND device_id=d.device_id) AND ${guard} AND ${exg}`,v),
      q(this.db,`INSERT INTO phone_exchange_outcomes (exchange_id,delegation_id,device_id,secret_digest,challenge,redirect_uri,renewal_key,head_handle_id,sealed_outcome,created_at,expires_at) SELECT :ex,:del,:dev,:exh,:ch,:ru,:key,:hid,:sealed,:now,:oexp WHERE EXISTS(SELECT 1 FROM device_access_handles WHERE handle_id=:hid AND device_id=:dev) AND ${exg}`,v),
      q(this.db,`UPDATE phone_signin_delegations SET exchange_redeemed_at=:now WHERE delegation_id=:del AND exchange_redeemed_at IS NULL AND EXISTS(SELECT 1 FROM phone_exchange_outcomes WHERE exchange_id=:ex)`,v),
      q(this.db,'DELETE FROM browser_exchanges WHERE exchange_id=:ex AND EXISTS(SELECT 1 FROM phone_exchange_outcomes WHERE exchange_id=:ex)',v),
      q(this.db,'INSERT INTO tx_assert SELECT CASE WHEN EXISTS(SELECT 1 FROM phone_exchange_outcomes WHERE exchange_id=:ex AND head_handle_id=:hid AND sealed_outcome=:sealed) AND EXISTS(SELECT 1 FROM device_access_handles WHERE handle_id=:hid) AND NOT EXISTS(SELECT 1 FROM browser_exchanges WHERE exchange_id=:ex) AND EXISTS(SELECT 1 FROM phone_signin_delegations WHERE delegation_id=:del AND exchange_redeemed_at=:now) THEN 1 ELSE 0 END',v),
    ];
    try{await this.db.batch(stmts);}
    catch{
      // A concurrent identical request may have committed first: settle from its outcome, otherwise fail closed.
      const won=await this.db.prepare('SELECT delegation_id,device_id,secret_digest,challenge,redirect_uri,renewal_key,head_handle_id,sealed_outcome,created_at,expires_at FROM phone_exchange_outcomes WHERE exchange_id=?1').bind(c.id).first();
      return won?this.#replay({row:won,c,challenge,redirectUri,renewalKey,now:this.now(),exchangeId:c.id}):undefined;
    }
    return outcome;
  }
  async #replay({row,c,challenge,redirectUri,renewalKey,now,exchangeId}){
    if(row.secret_digest!==c.hash||row.challenge!==challenge||row.redirect_uri!==redirectUri||row.renewal_key!==renewalKey||now>=row.expires_at)return undefined;
    const cipher=await this.loadCipher().catch(()=>null);if(!cipher)return undefined;
    const v={del:row.delegation_id,hid:row.head_handle_id,now,dev:row.device_id};
    const ok=await q(this.db,`SELECT 1 AS x FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id JOIN phone_signin_delegations pd ON pd.delegation_id=:del AND pd.revoked_at IS NULL JOIN access_lineages l ON l.device_id=d.device_id AND l.head_handle_id=:hid JOIN device_access_handles h ON h.handle_id=:hid AND h.device_id=d.device_id AND h.lineage_id=l.lineage_id AND h.expires_at>:now AND h.renewed_at IS NULL WHERE d.device_id=:dev AND ${ACTIVE.replaceAll('?3',':now')}`,v).first();
    if(!ok)return undefined;
    try{const out=JSON.parse(await cipher.decrypt(JSON.parse(row.sealed_outcome),sealContext(exchangeId,row.created_at,row.expires_at)));
      return out&&out.renewal?.handleId===row.head_handle_id?out:undefined;}catch{return undefined;}
  }
  async cleanup({limit=100}={}){if(!Number.isSafeInteger(limit)||limit<1||limit>500)throw new TypeError('Bounded cleanup required');const r=await this.db.prepare('DELETE FROM browser_exchanges WHERE exchange_id IN (SELECT exchange_id FROM browser_exchanges WHERE expires_at<=?1 ORDER BY expires_at LIMIT ?2)').bind(this.now(),limit).run();return r.meta.changes;}
}
