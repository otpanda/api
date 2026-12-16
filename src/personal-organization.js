import {SESSION_METHOD_JOIN_DELEGATED as MJ,SESSION_METHOD_ACTIVE_DELEGATED as MA} from './session-method.js';
import {overlayOrganizationWinners,serverStamp,stampCompare,NEWER,ORGANIZATION_MAX_BYTES,organizationProjectionViolation} from './workspace-metadata.js';
const MAX_BYTES = ORGANIZATION_MAX_BYTES;
function identifier(v) { if(typeof v!=='string'||!v.trim()||v.length>256||/[\x00-\x1f\x7f]/.test(v))throw new TypeError('Invalid organization identifier'); return v; }
function exact(v,keys) { if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).length!==keys.length||keys.some(k=>!Object.hasOwn(v,k)))throw new TypeError('Invalid organization document'); }
function validate(document) {
 exact(document,['tags','entries']);
 if(!Array.isArray(document.tags)||document.tags.length>100||!Array.isArray(document.entries)||document.entries.length>1000)throw new TypeError('Invalid organization size');
 const ids=new Set(),labels=new Set();
 const tags=document.tags.map(t=>{
  exact(t,['id','label']);identifier(t.id);
  if(typeof t.label!=='string'||t.label!==t.label.trim().replace(/\s+/g,' ')||!t.label||[...t.label].length>80||/[\x00-\x1f\x7f]/.test(t.label)||ids.has(t.id)||labels.has(t.label.toLowerCase()))throw new TypeError('Invalid personal tag');
  ids.add(t.id);labels.add(t.label.toLowerCase());return {id:t.id,label:t.label};
 });
 const entriesSeen=new Set();
 const entries=document.entries.map(e=>{
  exact(e,['entryId','pinned','tagIds']);identifier(e.entryId);
  if(entriesSeen.has(e.entryId)||typeof e.pinned!=='boolean'||!Array.isArray(e.tagIds)||e.tagIds.length>100||new Set(e.tagIds).size!==e.tagIds.length||e.tagIds.some(id=>!ids.has(id)))throw new TypeError('Invalid entry preferences');
  entriesSeen.add(e.entryId);return {entryId:e.entryId,pinned:e.pinned,tagIds:[...e.tagIds]};
 });
 const value={tags,entries};if(new TextEncoder().encode(JSON.stringify(value)).byteLength>MAX_BYTES)throw new TypeError('Organization document too large');return value;
}
const ACCESS = `EXISTS (SELECT 1 FROM entries e WHERE e.entry_id=p.value->>'$.entryId' AND (e.owner_id=?1 OR EXISTS(SELECT 1 FROM entry_readers s WHERE s.entry_id=e.entry_id AND s.recipient_id=?1 AND s.revoked_at IS NULL)))`;
function guardJson(guard,viewerId) {
 if(guard===undefined)return null; // Trusted internal calls only; HTTP always supplies a guard.
 if(!guard||guard.ownerId!==viewerId||typeof guard.deviceId!=='string'||!Number.isSafeInteger(guard.generation)||!Number.isSafeInteger(guard.expiresAt))throw new TypeError('Invalid session guard');
 return JSON.stringify(guard);
}
function sessionGuard(param,now) {
 return `(?${param} IS NULL OR EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=json_extract(?${param},'$.deviceId') AND d.owner_id=?1 AND d.generation=json_extract(?${param},'$.generation') AND s.generation=d.generation AND d.revoked_at IS NULL AND ${MA} AND d.client_kind IN ('web','android') AND d.created_at<=?${now} AND d.expires_at>?${now} AND json_extract(?${param},'$.expiresAt')>?${now}))`;
}
// Internal service only, not an HTTP route. viewerId must come from validated
// session identity, never from body/path or the owner of a shared entry. Tags
// and pins grant no access. Frequency policy is deliberately not encoded here.
export class PersonalOrganizationStore {
 #db; #clock;
 constructor(db,{clock=Date.now}={}) {this.#db=db;this.#clock=clock;}
 async read(viewerId) {
  identifier(viewerId);
  // One batch is one consistent snapshot: revision, tag definitions and per-field rows.
  const [rev,tagRows,fieldRows]=await this.#db.batch([
   this.#db.prepare('SELECT revision FROM personal_organization WHERE viewer_id=?1').bind(viewerId),
   this.#db.prepare('SELECT tag_id AS id,label FROM personal_tags WHERE viewer_id=?1 ORDER BY rowid').bind(viewerId),
   this.#db.prepare(`SELECT w.entry_id AS entryId,w.field,w.value FROM workspace_metadata_winners w WHERE w.owner_id=?1 AND (w.field='pinned' OR w.field LIKE 'tag/%') AND EXISTS(SELECT 1 FROM entries e WHERE e.entry_id=w.entry_id AND (e.owner_id=?1 OR EXISTS(SELECT 1 FROM entry_readers s WHERE s.entry_id=e.entry_id AND s.recipient_id=?1 AND s.revoked_at IS NULL))) ORDER BY w.entry_id,w.field`).bind(viewerId)
  ]);
  const tags=tagRows.results.map(t=>({id:t.id,label:t.label})),defined=new Set(tags.map(t=>t.id));
  const byEntry=new Map();
  for(const r of fieldRows.results){
   if(JSON.parse(r.value)!==true)continue;
   const e=byEntry.get(r.entryId)??{entryId:r.entryId,pinned:false,tagIds:[]};
   if(r.field==='pinned')e.pinned=true;else{const id=r.field.slice(4);if(defined.has(id))e.tagIds.push(id);}
   byEntry.set(r.entryId,e);
  }
  const entries=[...byEntry.values()].filter(e=>e.pinned||e.tagIds.length>0);
  return {revision:rev.results[0]?.revision??0,tags,entries};
 }
 async replace(viewerId,expectedRevision,input,guard) {
  identifier(viewerId);
  if(!Number.isSafeInteger(expectedRevision)||expectedRevision<0||expectedRevision>=Number.MAX_SAFE_INTEGER)throw new TypeError('Invalid organization revision');
  const guardValue=guardJson(guard,viewerId);
  const now=this.#clock();if(!Number.isSafeInteger(now)||now<0)throw new TypeError('Invalid clock');
  // Legacy online writer compatibility: newer recorded per-field winners are
  // overlaid onto the incoming document, and every preference the PUT
  // actually changes is recorded with the server stamp in the same
  // transaction, so a delayed offline arrival never receives a fresh
  // timestamp, an unchanged echo is never redated, and a newer recorded edit
  // is never silently overwritten. Re-validate the merged document.
  const stamp=serverStamp(now);
  const valid=validate(input);
  // Online PUT keeps its existing revision contract. A label edit records a
  // stamp in the same commit; unrelated pin/membership writes do not restamp
  // unchanged definitions. A future-stamped winner is not overwritten.
  const priorTags=await this.#db.prepare('SELECT tag_id AS id,label,edited_at AS editedAt,edit_device AS device,edit_operation AS operation FROM personal_tags WHERE viewer_id=?1').bind(viewerId).all();
  const previous=new Map(priorTags.results.map(t=>[t.id,t]));
  const stampedTags=valid.tags.map(tag=>{
   const prior=previous.get(tag.id);
   if(!prior)return{...tag,...stamp};
   if(prior.label===tag.label)return prior;
   if(prior.device==='server'&&prior.editedAt>=now)return{...tag,...stamp,editedAt:prior.editedAt+1};
   return stampCompare(prior,stamp)>0?prior:{...tag,...stamp};
  });
  const tags=stampedTags.map(({id,label})=>({id,label}));
  // The PUT body alone validated, but a newer queued definition winner kept
  // above can collide with a label the body gives another tag. The merged
  // projection must stay one-label-per-tag: reject typed, commit nothing, so
  // the client refreshes winners instead of corrupting the projection.
  const seen=new Set();
  for(const t of tags){const key=t.label.toLowerCase();if(seen.has(key))return{ok:false,status:409,error:'tag_label_conflict'};seen.add(key);}
  const overlay=await overlayOrganizationWinners(this.#db,viewerId,{...valid,tags},stamp);
  const final=validate(overlay.document);
  // The merged OUTPUT, not only the client's input, must fit the legacy
  // envelope at the post-write revision: overlaying a newer recorded field or
  // a longer revision digit must never strand the account past the cap. A
  // genuinely reducing save stays available so an oversized account recovers.
  const violation=organizationProjectionViolation(final,expectedRevision+1,await this.read(viewerId).then(r=>({tags:r.tags,entries:r.entries})));
  if(violation)return{ok:false,status:422,error:violation};
  const marker=`EXISTS(SELECT 1 FROM personal_organization po WHERE po.viewer_id=?1 AND po.operation=?2)`;
  const tagsJson=JSON.stringify(stampedTags),upsertsJson=JSON.stringify(overlay.upserts);
  // Few statements on purpose: tags and per-field rows are written set-based,
  // so a save costs a fixed handful of queries however many pins or tags there are.
  const result=await this.#db.batch([
   this.#db.prepare(`INSERT INTO personal_organization(viewer_id,revision,updated_at) SELECT ?1,0,?2 WHERE ${sessionGuard(3,2)} ON CONFLICT(viewer_id) DO NOTHING`).bind(viewerId,now,guardValue),
   // The CAS stamps a UNIQUE operation marker. Every write below tests that
   // exact marker inside the same batch, so a stale, rejected or racing CAS
   // commits nothing at all (no revision probe, no commit-then-compensate).
   this.#db.prepare(`UPDATE personal_organization SET revision=revision+1,updated_at=?3,operation=?6 WHERE viewer_id=?1 AND revision=?4 AND ${sessionGuard(5,3)} AND NOT EXISTS(SELECT 1 FROM json_each(?2,'$.entries') p WHERE NOT ${ACCESS}) AND NOT EXISTS(SELECT 1 FROM json_each(?7) t JOIN personal_tag_tombstones x ON x.viewer_id=?1 AND x.tag_id=t.value->>'$.id')`).bind(viewerId,JSON.stringify(final),now,expectedRevision,guardValue,stamp.operation,tagsJson),
   // Whole-document removal remains an explicit deletion: the tombstone and
   // existing tag-membership cascade are guarded by this same transaction.
   this.#db.prepare(`INSERT INTO personal_tag_tombstones(viewer_id,tag_id,edited_at,edit_device,edit_operation) SELECT viewer_id,tag_id,?4,'server',?2 FROM personal_tags WHERE viewer_id=?1 AND ${marker} AND NOT EXISTS(SELECT 1 FROM json_each(?3) t WHERE t.value->>'$.id'=personal_tags.tag_id) ON CONFLICT(viewer_id,tag_id) DO NOTHING`).bind(viewerId,stamp.operation,tagsJson,now),
   this.#db.prepare(`DELETE FROM personal_tags WHERE viewer_id=?1 AND ${marker} AND NOT EXISTS(SELECT 1 FROM json_each(?3) t WHERE t.value->>'$.id'=personal_tags.tag_id)`).bind(viewerId,stamp.operation,tagsJson),
   this.#db.prepare(`INSERT INTO personal_tags(viewer_id,tag_id,label,edited_at,edit_device,edit_operation) SELECT ?1,t.value->>'$.id',t.value->>'$.label',t.value->>'$.editedAt',t.value->>'$.device',t.value->>'$.operation' FROM json_each(?3) t WHERE ${marker} ON CONFLICT(viewer_id,tag_id) DO UPDATE SET label=excluded.label,edited_at=excluded.edited_at,edit_device=excluded.edit_device,edit_operation=excluded.edit_operation`).bind(viewerId,stamp.operation,tagsJson),
   // Per-field rows. The entry must still exist, which is the foreign key that failed in production (#401).
   this.#db.prepare(`INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) SELECT ?1,u.value->>'$.entryId',u.value->>'$.field',CASE WHEN u.value->>'$.value' IN (1,'1','true') THEN 'true' ELSE 'false' END,u.value->>'$.editedAt',?4,?2,?5 FROM json_each(?3) u WHERE ${marker} AND EXISTS(SELECT 1 FROM entries ex WHERE ex.entry_id=u.value->>'$.entryId') ON CONFLICT(owner_id,entry_id,field) DO UPDATE SET value=excluded.value,edited_at=excluded.edited_at,device=excluded.device,operation=excluded.operation,recorded_at=excluded.recorded_at WHERE ${marker} AND ${NEWER}`).bind(viewerId,stamp.operation,upsertsJson,stamp.device,now)
  ]);
  return result[1].meta.changes>=1 ? {ok:true,revision:expectedRevision+1} : {ok:false};
 }
 async recordSuccessfulCopy(viewerId,{entryId,receiptId,createdAt},guard) {
  identifier(viewerId);identifier(entryId);
  const guardValue=guardJson(guard,viewerId);
  const now=this.#clock();
  if(typeof receiptId!=='string'||!/^[A-Za-z0-9_-]{22,64}$/.test(receiptId)||!Number.isSafeInteger(createdAt)||createdAt<now-300000||createdAt>now+30000)throw new TypeError('Invalid copy receipt');
  const day=Math.floor(now/86400000);
  const access=`EXISTS(SELECT 1 FROM entries e WHERE e.entry_id=?2 AND (e.owner_id=?1 OR EXISTS(SELECT 1 FROM entry_readers s WHERE s.entry_id=e.entry_id AND s.recipient_id=?1 AND s.revoked_at IS NULL)))`;
  const result=await this.#db.batch([
   this.#db.prepare('DELETE FROM personal_copy_receipts WHERE viewer_id=?1 AND accepted_at<?2').bind(viewerId,now-600000),
   this.#db.prepare(`INSERT INTO personal_copy_receipts(viewer_id,receipt_id,accepted_at) SELECT ?1,?3,?4 WHERE ${access} AND ${sessionGuard(6,4)} AND (SELECT count(*) FROM personal_copy_receipts WHERE viewer_id=?1)<1000 AND ((SELECT count(DISTINCT entry_id) FROM personal_copy_days WHERE viewer_id=?1 AND day>=?5)<1000 OR EXISTS(SELECT 1 FROM personal_copy_days WHERE viewer_id=?1 AND entry_id=?2 AND day>=?5)) ON CONFLICT DO NOTHING`).bind(viewerId,entryId,receiptId,now,day-89,guardValue),
   this.#db.prepare(`INSERT INTO personal_copy_days(viewer_id,entry_id,day,copies) SELECT ?1,?2,?3,1 WHERE changes()=1 ON CONFLICT(viewer_id,entry_id,day) DO UPDATE SET copies=MIN(copies+1,1000)`).bind(viewerId,entryId,day),
   this.#db.prepare('DELETE FROM personal_copy_days WHERE viewer_id=?1 AND day<?2').bind(viewerId,day-89)
  ]);
  return {accepted:result[1].meta.changes===1};
 }
 async ranking(viewerId) {
  identifier(viewerId);const today=Math.floor(this.#clock()/86400000);
  const rows=await this.#db.prepare(`SELECT c.entry_id,c.day,c.copies FROM personal_copy_days c JOIN entries e ON e.entry_id=c.entry_id WHERE c.viewer_id=?1 AND c.day>=?2 AND c.day<=?3 AND (e.owner_id=?1 OR EXISTS(SELECT 1 FROM entry_readers s WHERE s.entry_id=e.entry_id AND s.recipient_id=?1 AND s.revoked_at IS NULL)) ORDER BY c.entry_id,c.day LIMIT 90000`).bind(viewerId,today-89,today).all();
  const scores=new Map();
  for(const row of rows.results)scores.set(row.entry_id,(scores.get(row.entry_id)??0)+row.copies*Math.pow(0.5,(today-row.day)/7));
  return [...scores].map(([entryId,score])=>({entryId,score}));
 }
 toString(){return 'PersonalOrganizationStore(redacted)';}
}
