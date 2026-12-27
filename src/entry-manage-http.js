import {json,takeRateLimit} from './sessions.js';
import {SESSION_METHOD_JOIN_DELEGATED as MJ,SESSION_METHOD_ACTIVE_DELEGATED as MA} from './session-method.js';
import {createDeviceSessionAuth} from './device-session-auth.js';
import {ENTRY_BIN_TTL_MS,moveEntryToBin,restoreStatements} from './entry-bin.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',cors={'Access-Control-Allow-Origin':APP,Vary:'Origin'},ID=/^[A-Za-z0-9_-]{1,128}$/;
// Exported so the edge host's path tables can be asserted against this list: a route that exists
// here but not at the edge is a 404 the handler never sees (api#262: entry/bin and entry/restore).
export const ENTRY_MANAGE_PATHS=Object.freeze(['/v1/manage/entry/rename','/v1/manage/entry/account','/v1/manage/entry/delete','/v1/manage/entry/remove','/v1/manage/entry/restore','/v1/manage/entry/bin']);
const PATHS=new Set(ENTRY_MANAGE_PATHS);
// Owner rename/account/delete and recipient-only remove. Delete and remove take {entryId}.
// Web device bearer only (no cookie, automation token or native token), owner-only by SQL: a recipient or stranger gets 404.
// Same stack as passkey rename: no extra proof. The write is bound to the live device session; label/account triggers bump
// entries.mutation_revision (invalidating pending assignments) and write the realtime outbox row.
// native=true additionally serves ANDROID: a request with NO Origin header and an android device bearer, no CORS, exact application/json.
// Same fields, rate limit, owner scoping and write as web. A browser (Origin present) can only take the web path; an android token
// with an Origin or a web token without one is refused by the session auth.
export function createEntryManageHttp({db,sessions,clock=Date.now,native=false}={}){
 const webAuth=createDeviceSessionAuth({sessions}),androidAuth=native?createDeviceSessionAuth({sessions,native:true}):undefined;
 return {async fetch(request){
  const url=new URL(request.url);
  if(url.origin!==API||!PATHS.has(url.pathname))return json({error:'not_found'},404);
  const android=request.headers.get('origin')===null;
  if(android?!native:request.headers.get('origin')!==APP)return json({error:'forbidden'},403);
  const auth=android?androidAuth:webAuth,kind=android?'android':'web';
  const reply=(body,status=200,headers={})=>json(body,status,android?{'Cache-Control':'no-store',...headers}:{...cors,...headers});
  if(url.search)return reply({error:'invalid_request'},400);
  if(request.method==='OPTIONS'&&!android){
   const h=(request.headers.get('access-control-request-headers')??'').toLowerCase().split(',').map(v=>v.trim()).filter(Boolean);
   return request.headers.get('access-control-request-method')==='POST'&&h.every(v=>['authorization','content-type'].includes(v))?new Response(null,{status:204,headers:{...cors,'Cache-Control':'no-store','Access-Control-Allow-Methods':'POST','Access-Control-Allow-Headers':'Authorization, Content-Type','Access-Control-Max-Age':'600'}}):reply({error:'forbidden'},403);
  }
  if(request.method!=='POST')return reply({error:'method_not_allowed'},405);
  const viewer=await auth.authenticate(request);if(!viewer)return reply({error:'unauthorized'},401);
  // A token can outlive its own device session: revoked, expired, or a security
  // generation bump after the token was minted. Delete and restore answer that
  // distinctly instead of with the 404 an unknown entry gets, because the app's
  // offline queue reads a 404 as "the server has no such entry, the intent is
  // done" and drops a delete it should have retried (app#721). The answer is
  // about the caller's own session and says nothing about the entry, so a
  // revoked device still learns nothing about what exists.
  const sessionLive=now=>db.prepare(`SELECT 1 AS ok FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?1 AND d.owner_id=?2 AND d.generation=?3 AND s.generation=?3 AND d.client_kind='${kind}' AND d.revoked_at IS NULL AND ${MA} AND d.created_at<=?4 AND d.expires_at>?4`).bind(viewer.deviceId,viewer.ownerId,viewer.generation,now).first();
  // Every route here binds its work to a live session, so a dead one is refused
  // before the request is even read: a queued rename is as much a lost offline
  // change as a queued delete (app#721). The answer is about the caller's own
  // session and says nothing about any entry.
  if(!await sessionLive(clock()))return reply({error:'session_inactive'},401);
  const ct=request.headers.get('content-type')??'';
  if((android?ct!=='application/json':ct.split(';')[0].trim()!=='application/json')||!request.body)return reply({error:'invalid_request'},400);
  const reader=request.body.getReader(),parts=[];let size=0;
  try{for(;;){const p=await reader.read();if(p.done)break;size+=p.value.byteLength;if(size>4096){await reader.cancel();return reply({error:'invalid_request'},400);}parts.push(p.value);}}catch{return reply({error:'invalid_request'},400);}
  let body;try{const bytes=new Uint8Array(size);let i=0;for(const p of parts){bytes.set(p,i);i+=p.byteLength;}body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{return reply({error:'invalid_request'},400);}
  // Recently deleted: the owner's bin, newest first. The 48-hour window is part
  // of the query, so a row the purge has not reached yet is already gone from
  // this listing. No secrets, no sharing detail: the bin is a name and a clock.
  if(url.pathname.endsWith('/bin')){
   if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==0)return reply({error:'invalid_request'},400);
   const rate=await takeRateLimit(db,'entry-remove:'+viewer.ownerId,{now:clock(),limit:30});if(!rate.allowed)return reply({error:'rate_limited'},429,{'Retry-After':String(rate.retryAfter)});
   const active=`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?3 AND d.owner_id=?2 AND d.generation=?4 AND s.generation=?4 AND d.client_kind='${kind}' AND d.revoked_at IS NULL AND ${MA} AND d.created_at<=?5 AND d.expires_at>?5)`;
   const now=clock(),cutoff=now-ENTRY_BIN_TTL_MS;
   const rows=await db.prepare(`SELECT entry_id AS entryId,json_extract(snapshot,'$.entries[0].label') AS label,deleted_at AS deletedAt FROM entry_bin WHERE owner_id=?2 AND deleted_at>?6 AND ${active} ORDER BY deleted_at DESC,entry_id LIMIT 500`).bind(null,viewer.ownerId,viewer.deviceId,viewer.generation,now,cutoff).all();
   return reply({entries:(rows.results??[]).map(r=>({entryId:r.entryId,label:r.label,deletedAt:r.deletedAt,expiresAt:r.deletedAt+ENTRY_BIN_TTL_MS}))});
  }
  // Restore from the bin. The 48-hour window is enforced here as well as in the
  // listing, so an expired entry is 404 even if the purge has not run.
  if(url.pathname.endsWith('/restore')){
   if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).join()!=='entryId'||typeof body.entryId!=='string'||!ID.test(body.entryId))return reply({error:'invalid_request'},400);
   const rate=await takeRateLimit(db,'entry-remove:'+viewer.ownerId,{now:clock(),limit:30});if(!rate.allowed)return reply({error:'rate_limited'},429,{'Retry-After':String(rate.retryAfter)});
   const active=`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?3 AND d.owner_id=?2 AND d.generation=?4 AND s.generation=?4 AND d.client_kind='${kind}' AND d.revoked_at IS NULL AND ${MA} AND d.created_at<=?5 AND d.expires_at>?5)`;
   const args=[body.entryId,viewer.ownerId,viewer.deviceId,viewer.generation,clock()],cutoff=args[4]-ENTRY_BIN_TTL_MS;
   const binned=await db.prepare(`SELECT snapshot FROM entry_bin WHERE entry_id=?1 AND owner_id=?2 AND deleted_at>?6 AND ${active}`).bind(...args,cutoff).first();
   if(!binned){
    // Restoring a live entry is a no-op, not an error: the caller may have
    // restored from another device first.
    const live=await db.prepare(`SELECT 1 AS ok FROM entries WHERE entry_id=?1 AND owner_id=?2 AND ${active}`).bind(...args).first();
    return live?reply({ok:true,restored:false}):reply({error:'not_found'},404);
   }
   const snapshot=JSON.parse(binned.snapshot);
   await db.batch([...restoreStatements(db,snapshot),db.prepare('DELETE FROM entry_bin WHERE entry_id=?1 AND owner_id=?2').bind(body.entryId,viewer.ownerId)]);
   return reply({ok:true,restored:true});
  }
  if(url.pathname.endsWith('/delete')||url.pathname.endsWith('/remove')){
   if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).join()!=='entryId'||typeof body.entryId!=='string'||!ID.test(body.entryId))return reply({error:'invalid_request'},400);
   const rate=await takeRateLimit(db,'entry-remove:'+viewer.ownerId,{now:clock(),limit:30});if(!rate.allowed)return reply({error:'rate_limited'},429,{'Retry-After':String(rate.retryAfter)});
   const active=`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?3 AND d.owner_id=?2 AND d.generation=?4 AND s.generation=?4 AND d.client_kind='${kind}' AND d.revoked_at IS NULL AND ${MA} AND d.created_at<=?5 AND d.expires_at>?5)`;
   const args=[body.entryId,viewer.ownerId,viewer.deviceId,viewer.generation,clock()];
   // Owner delete is a 48-hour move, not a removal: the entry leaves every list
   // at once and waits in entry_bin with everything the cascade would destroy.
   // The session condition rides inside the write, as before.
   if(url.pathname.endsWith('/delete')){
    const now=args[4],cutoff=now-ENTRY_BIN_TTL_MS;
    // The route's own pre-read carries the live-session predicate, as it did
    // before the bin existed. A revoked device must get 404 and must not learn
    // whether the entry exists, so that decision is never left to the write.
    const live=await db.prepare(`SELECT mutation_revision AS revision FROM entries WHERE entry_id=?1 AND owner_id=?2 AND ${active}`).bind(...args).first();
    if(!live){
     // A repeat delete is idempotent: the app's offline drain retries, and the
     // second attempt must answer with the same deletedAt, not 404.
     const binned=await db.prepare('SELECT deleted_at AS deletedAt FROM entry_bin WHERE entry_id=?1 AND owner_id=?2 AND deleted_at>?3').bind(body.entryId,viewer.ownerId,cutoff).first();
     return binned?reply({ok:true,deletedAt:binned.deletedAt}):reply({error:'not_found'},404);
    }
    const guardActive=`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?4 AND d.owner_id=?2 AND d.generation=?5 AND s.generation=?5 AND d.client_kind='${kind}' AND d.revoked_at IS NULL AND ${MA} AND d.created_at<=?6 AND d.expires_at>?6)`;
    const moved=await moveEntryToBin(db,{entryId:body.entryId,ownerId:viewer.ownerId,deletedBy:viewer.deviceId,now,guard:{sql:` AND ${guardActive}`,args:[viewer.deviceId,viewer.generation,now]}});
    if(moved)return reply({ok:true,deletedAt:moved.deletedAt});
    // 409 only for a zero-change delete on a still-live entry: the caller's own
    // session was live a moment ago and lost a race, so a retry is meaningful.
    if(moved===false)return reply({error:'conflict'},409);
    // moved===null: the entry left entries between our pre-read and the move, so
    // this delete or another one succeeded. Answer from the bin with the same
    // deletedAt, or the offline drain would drop a delete that actually landed.
    const raced=await db.prepare('SELECT deleted_at AS deletedAt FROM entry_bin WHERE entry_id=?1 AND owner_id=?2 AND deleted_at>?3').bind(body.entryId,viewer.ownerId,cutoff).first();
    return raced?reply({ok:true,deletedAt:raced.deletedAt}):reply({error:'not_found'},404);
   }
   // Recipient removal also clears their viewer-private winners, so a later
   // re-accept never replays metadata they submitted before removing.
   const result=await db.batch([
    db.prepare(`INSERT INTO recipient_entry_exclusions(recipient_id,entry_id,created_at) SELECT ?2,e.entry_id,?5 FROM entries e WHERE e.entry_id=?1 AND e.owner_id<>?2 AND EXISTS(SELECT 1 FROM entry_readers r WHERE r.entry_id=e.entry_id AND r.recipient_id=?2) AND ${active} ON CONFLICT(recipient_id,entry_id) DO NOTHING`).bind(...args),
    // Advance the durable access generation only when THIS call excluded the
    // entry (created_at binds this exact batch), so a later re-accept never
    // matches a stale pre-removal incarnation, even within one millisecond.
    db.prepare(`INSERT INTO recipient_access_generations(recipient_id,entry_id,generation) SELECT ?2,?1,1 WHERE EXISTS(SELECT 1 FROM recipient_entry_exclusions x WHERE x.recipient_id=?2 AND x.entry_id=?1 AND x.created_at=?3) ON CONFLICT(recipient_id,entry_id) DO UPDATE SET generation=generation+1`).bind(args[0],args[1],args[4]),
    db.prepare('DELETE FROM workspace_metadata_winners WHERE owner_id=?2 AND entry_id=?1').bind(args[0],args[1])
   ]);
   if(result[0].meta.changes>=1)return reply({ok:true});
   const prior=await db.prepare(`SELECT 1 FROM recipient_entry_exclusions WHERE entry_id=?1 AND recipient_id=?2 AND ${active}`).bind(...args).first();
   return prior?reply({ok:true}):reply({error:'not_found'},404);
  }
  const rename=url.pathname.endsWith('/rename'),key=rename?'label':'accountName';
  if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==2||!Object.hasOwn(body,'entryId')||!Object.hasOwn(body,key)||typeof body.entryId!=='string'||!ID.test(body.entryId))return reply({error:'invalid_request'},400);
  const raw=body[key],value=typeof raw==='string'?raw.trim():raw;
  if(rename?(typeof value!=='string'||!value.trim()||value.length>120):(value!==null&&(typeof value!=='string'||!value.trim()||value.length>120)))return reply({error:'invalid_request'},400);
  // Canonical text is control-free: the stamped value must replay byte-identical.
  if(typeof value==='string'&&/[\x00-\x1f\x7f]/.test(value))return reply({error:'invalid_request'},400);
  const rate=await takeRateLimit(db,'entry-manage:'+viewer.ownerId,{now:clock(),limit:30});if(!rate.allowed)return reply({error:'rate_limited'},429,{'Retry-After':String(rate.retryAfter)});
  // Owner and live-session conditions sit inside the write. Triggers only fire on a real row update, so changes>=1 means this owner's entry changed.
  const now=clock(),column=rename?'label':'account_name',field=rename?'label':'account',operation=crypto.randomUUID();
  const active=`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=?4 AND d.owner_id=?3 AND d.generation=?5 AND s.generation=?5 AND d.client_kind='${kind}' AND d.revoked_at IS NULL AND ${MA} AND d.created_at<=?6 AND d.expires_at>?6)`;
  const args=[value,body.entryId,viewer.ownerId,viewer.deviceId,viewer.generation,now];
  // Legacy online writer compatibility: record this edit's server stamp and
  // align the canonical column with the per-field winner in the same
  // transaction, so a delayed offline arrival never gets a fresh timestamp
  // and a NEWER recorded edit is never silently overwritten. Sequential
  // online writes inside one millisecond stay ordered: the server stamp
  // bumps past a same-or-later SERVER stamp only.
  const prior=await db.prepare('SELECT edited_at AS editedAt,device FROM workspace_metadata_winners WHERE owner_id=?3 AND entry_id=?2 AND field=?7').bind(...args,field).first();
  const stampAt=prior&&prior.device==='server'&&prior.editedAt>=now?prior.editedAt+1:now;
  const upsert=db.prepare(`INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) SELECT ?3,?2,?7,?8,?10,'server',?9,?6 WHERE EXISTS(SELECT 1 FROM entries e WHERE e.entry_id=?2 AND e.owner_id=?3 AND ${active}) ON CONFLICT(owner_id,entry_id,field) DO UPDATE SET value=excluded.value,edited_at=excluded.edited_at,device=excluded.device,operation=excluded.operation,recorded_at=excluded.recorded_at WHERE (EXISTS(SELECT 1 FROM entries e WHERE e.entry_id=?2 AND e.owner_id=?3) AND ${active}) AND ((excluded.edited_at>workspace_metadata_winners.edited_at)OR(excluded.edited_at=workspace_metadata_winners.edited_at AND excluded.device>workspace_metadata_winners.device)OR(excluded.edited_at=workspace_metadata_winners.edited_at AND excluded.device=workspace_metadata_winners.device AND excluded.operation>workspace_metadata_winners.operation))`).bind(...args,field,JSON.stringify(value),operation,stampAt);
  const align=db.prepare(`UPDATE entries SET ${column}=json_extract((SELECT w.value FROM workspace_metadata_winners w WHERE w.owner_id=?3 AND w.entry_id=?2 AND w.field=?7),'$') WHERE entry_id=?2 AND owner_id=?3 AND ${column} IS NOT json_extract((SELECT w.value FROM workspace_metadata_winners w WHERE w.owner_id=?3 AND w.entry_id=?2 AND w.field=?7),'$') AND ${active}`).bind(...args,field);
  const r=await db.batch([db.prepare(`UPDATE entries SET ${column}=?1 WHERE entry_id=?2 AND owner_id=?3 AND ${column} IS NOT ?1 AND ${active}`).bind(...args),upsert,align]);
  if(r[0].meta.changes>=1||r[2].meta.changes>=1)return reply({ok:true});
  const same=await db.prepare(`SELECT entry_id FROM entries WHERE entry_id=?2 AND owner_id=?3 AND ${column} IS ?1 AND ${active}`).bind(...args).first();
  return same?reply({ok:true}):reply({error:'not_found'},404);
 }};
}
