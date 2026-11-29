import {SESSION_METHOD_JOIN_DELEGATED as MJ,SESSION_METHOD_ACTIVE_DELEGATED as MA} from './session-method.js';
// Skew limit: an edit stamped further ahead of server time fails typed
// clock_skew (retryable) and is NEVER restamped: clamping would falsify the
// edit's identity. The response carries serverTime so a client with a
// transient clock error can recalibrate against a verified source and rearm
// the SAME pending edit once the original stamp is no longer beyond the
// limit; an unsynced pending edit is never permanently parked.
const SKEW_LIMIT_MS=86400000;
const STAMP_ID=/^[A-Za-z0-9_-]{1,64}$/;
function identifier(v){if(typeof v!=='string'||!v.trim()||v.length>256||/[\x00-\x1f\x7f]/.test(v))throw new TypeError('Invalid identifier');return v;}
// Lexicographic (editedAt, device, operation), matching the client ordering.
export function stampCompare(a,b){return a.editedAt!==b.editedAt?a.editedAt-b.editedAt:a.device!==b.device?(a.device<b.device?-1:1):a.operation!==b.operation?(a.operation<b.operation?-1:1):0;}
async function digest(text){const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));return btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');}
// Server-issued opaque incarnation for the current life of an entry: derived
// from durable creation identity, never from edit timestamps. Delete+recreate
// yields a new entry_id, hence a new incarnation. For a RECIPIENT the
// incarnation also binds the durable per-viewer-entry access generation,
// which advances on every exclusion and re-accept, so a revoked-and-regranted
// share never matches a stale pending edit, even inside one millisecond.
export async function entryIncarnation(entryId,createdAt,reader=null){return digest('inc:'+entryId+':'+createdAt+(reader?':'+reader.viewerId+':'+reader.generation:''));}
function parseField(field){
 if(field==='label'||field==='account'||field==='pinned')return{kind:field};
 if(typeof field==='string'&&field.startsWith('tag/'))return{kind:'tag',tagId:identifier(field.slice(4))};
 throw new TypeError('Invalid metadata field');
}
function validateEdit(edit){
 if(!edit||typeof edit!=='object'||Array.isArray(edit))throw new TypeError('Invalid edit');
 const keys=['owner','entry','incarnation','field','value','editedAt','device','operation'];
 if(Object.keys(edit).length!==keys.length||keys.some(k=>!Object.hasOwn(edit,k)))throw new TypeError('Invalid edit');
 identifier(edit.owner);identifier(edit.entry);
 if(typeof edit.incarnation!=='string'||!edit.incarnation||edit.incarnation.length>128||/[\x00-\x1f\x7f]/.test(edit.incarnation))throw new TypeError('Invalid incarnation');
 if(!Number.isSafeInteger(edit.editedAt)||edit.editedAt<0)throw new TypeError('Invalid edit stamp');
 if(!STAMP_ID.test(edit.device)||!STAMP_ID.test(edit.operation))throw new TypeError('Invalid edit stamp');
 return parseField(edit.field);
}
// Canonical metadata text: already trimmed, free of control characters, and
// within the wire bounds (label 1..120, account 0..120). Noncanonical input
// is REJECTED, never silently normalized: the stored value must equal what
// was stamped so stamp replay is byte-identical.
function canonicalText(value,max){if(typeof value!=='string'||value.length>max||value!==value.trim()||/[\x00-\x1f\x7f]/.test(value))throw new TypeError('Canonical text required');return value;}
function validateValue(kind,value){
 if(kind==='label'){const v=canonicalText(value,120);if(!v)throw new TypeError('Canonical text required');return v;}
 // The account field carries a STRING on the wire: '' is the canonical
 // no-account value, stored as account_name NULL (NULL accepted from legacy
 // callers); envelopes always return '' for a NULL account.
 if(kind==='account')return value===null?null:(canonicalText(value,120)||null);
 if(typeof value!=='boolean')throw new TypeError('Invalid preference value');
 return value;
}
const wireValue=(field,value)=>field==='account'&&value===null?'':value;
function guardJson(guard,viewerId){
 if(guard===undefined)return null; // Trusted internal calls only; HTTP always supplies a guard.
 if(!guard||guard.ownerId!==viewerId||typeof guard.deviceId!=='string'||!Number.isSafeInteger(guard.generation)||!Number.isSafeInteger(guard.expiresAt))throw new TypeError('Invalid session guard');
 return JSON.stringify(guard);
}
function sessionGuard(param,now){return `(?${param} IS NULL OR EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=json_extract(?${param},'$.deviceId') AND d.owner_id=?1 AND d.generation=json_extract(?${param},'$.generation') AND s.generation=d.generation AND d.revoked_at IS NULL AND ${MA} AND d.client_kind IN ('web','android') AND d.created_at<=?${now} AND d.expires_at>?${now} AND json_extract(?${param},'$.expiresAt')>?${now}))`;}
const NEWER=`(excluded.edited_at>workspace_metadata_winners.edited_at)OR(excluded.edited_at=workspace_metadata_winners.edited_at AND excluded.device>workspace_metadata_winners.device)OR(excluded.edited_at=workspace_metadata_winners.edited_at AND excluded.device=workspace_metadata_winners.device AND excluded.operation>workspace_metadata_winners.operation)`;
// The optional guard gates BOTH the insert and the conflict update on live
// SQL state (session/access/ownership/CAS), so a winner row is never written
// after the authority it depends on is gone. Guard placeholders start at ?9.
export function upsertStatement(db,{ownerId,entryId,field,value,editedAt,device,operation,recordedAt},guard){
 const where=guard?`${guard.sql} AND `:'';
 return db.prepare(`INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) SELECT ?1,?2,?3,?4,?5,?6,?7,?8 ${guard?`WHERE ${guard.sql}`:''} ON CONFLICT(owner_id,entry_id,field) DO UPDATE SET value=excluded.value,edited_at=excluded.edited_at,device=excluded.device,operation=excluded.operation,recorded_at=excluded.recorded_at WHERE ${where}${NEWER}`).bind(ownerId,entryId,field,JSON.stringify(value),editedAt,device,operation,recordedAt,...(guard?guard.bind:[]));
}
// Server stamp for a legacy online writer (rename/account route, whole-document
// organization PUT). Written transactionally with the canonical change so a
// delayed offline arrival never receives a fresh timestamp.
export function serverStamp(now){return{editedAt:now,device:'server',operation:crypto.randomUUID()};}
// Overlay newer recorded winners onto an incoming whole-document organization
// PUT and produce the winner upserts for everything the PUT writes. Keeps the
// canonical document equal to the per-field latest-edit state: a PUT never
// silently overwrites a NEWER recorded edit, and its own fields are recorded
// with the server stamp in the same transaction.
export async function overlayOrganizationWinners(db,viewerId,document,stamp){
 const old=await db.prepare('SELECT document FROM personal_organization WHERE viewer_id=?1').bind(viewerId).first();
 const oldEntries=new Map(old?(JSON.parse(old.document).entries??[]).map(e=>[e.entryId,e]):[]);
 const winners=new Map();
 for(const w of (await db.prepare('SELECT entry_id AS entry,field,value,edited_at AS editedAt,device,operation FROM workspace_metadata_winners WHERE owner_id=?1').bind(viewerId).all()).results)winners.set(w.entry+'\n'+w.field,w);
 const inputEntries=new Map(document.entries.map(e=>[e.entryId,e]));
 const definedTags=new Set(document.tags.map(t=>t.id));
 // Membership for a tag the PUT removes from definitions is neither applied
 // nor recorded: definition changes stay PUT-owned until a tag-definition
 // sync operation is designed (known gap; bootstrap revision covers tags).
 const candidate=new Map();
 const consider=(entryId,field)=>{if(field.startsWith('tag/')&&!definedTags.has(field.slice(4)))return;candidate.set(entryId+'\n'+field,{entryId,field});};
 for(const [entryId,e] of inputEntries){consider(entryId,'pinned');for(const t of e.tagIds)consider(entryId,'tag/'+t);}
 for(const [entryId,e] of oldEntries){consider(entryId,'pinned');for(const t of e.tagIds)consider(entryId,'tag/'+t);}
 const finalEntries=new Map(),upserts=[];
 for(const {entryId,field} of candidate.values()){
  const input=inputEntries.get(entryId);
  let value=field==='pinned'?(input?input.pinned:false):(input?input.tagIds.includes(field.slice(4)):false);
  const existing=winners.get(entryId+'\n'+field);
  // Same-millisecond sequential online writes must stay ordered: a server
  // stamp bumps past a same-or-later SERVER stamp. A newer stamp from a real
  // client device still wins outright and is overlaid, never restamped.
  const serverTie=existing&&existing.device==='server'&&stamp.device==='server'&&existing.editedAt>=stamp.editedAt;
  let editedAt=stamp.editedAt;
  if(existing&&!serverTie&&stampCompare(existing,stamp)>0)value=JSON.parse(existing.value);
  else{if(serverTie)editedAt=existing.editedAt+1;upserts.push({entryId,field,value,editedAt});}
  if(value||(inputEntries.has(entryId)&&field==='pinned')){
   const e=finalEntries.get(entryId)??{entryId,pinned:false,tagIds:[]};
   if(field==='pinned')e.pinned=value===true;else if(value===true&&!e.tagIds.includes(field.slice(4)))e.tagIds.push(field.slice(4));
   finalEntries.set(entryId,e);
  }
 }
 const entries=[...finalEntries.values()].filter(e=>e.pinned||e.tagIds.length>0||inputEntries.has(e.entryId));
 return{document:{tags:document.tags,entries},upserts};
}
// Internal service only, not an HTTP route. viewerId must come from a validated
// session identity, never from body/path. Metadata never grants access and
// never touches seeds or deletion. One edit per applyEdit call, matching the
// mounted contract {edits:[one]}.
export class WorkspaceMetadataStore{
 #db;#clock;#limits;
 constructor(db,{clock=Date.now,limits={}}={}){this.#db=db;this.#clock=clock;const l={entries:5000,winners:100000,bytes:4*1024*1024,...limits};if(![l.entries,l.winners,l.bytes].every(v=>Number.isSafeInteger(v)&&v>=1))throw new TypeError('Bounded snapshot limits required');this.#limits=l;}
 async #accessEntry(viewerId,entryId){
  return await this.#db.prepare('SELECT e.owner_id AS owner,e.created_at AS created,COALESCE((SELECT g.generation FROM recipient_access_generations g WHERE g.entry_id=e.entry_id AND g.recipient_id=?2),0) AS generation FROM entries e WHERE e.entry_id=?1 AND (e.owner_id=?2 OR EXISTS(SELECT 1 FROM entry_readers s WHERE s.entry_id=e.entry_id AND s.recipient_id=?2 AND s.revoked_at IS NULL))').bind(entryId,viewerId).first();
 }
 async #winner(ownerId,entryId,field){
  const w=await this.#db.prepare('SELECT owner_id AS owner,entry_id AS entry,field,value,edited_at AS editedAt,device,operation FROM workspace_metadata_winners WHERE owner_id=?1 AND entry_id=?2 AND field=?3').bind(ownerId,entryId,field).first();
  return w?{...w,value:JSON.parse(w.value)}:null;
 }
 // Returns {ok:true,winner} with the AUTHORITATIVE winner (the submitted edit
 // when it wins, the recorded newer winner when it loses) or
 // {ok:false,status,error}. A losing edit is never an error and never restamped.
 async applyEdit(viewerId,edit,guard){
  identifier(viewerId);
  const kind=validateEdit(edit); // TypeError -> invalid_edit at the HTTP layer
  if(edit.owner!==viewerId)return{ok:false,status:400,error:'invalid_edit'};
  const now=this.#clock();
  if(!Number.isSafeInteger(now)||now<0)throw new TypeError('Invalid clock');
  if(edit.editedAt>now+SKEW_LIMIT_MS)return{ok:false,status:400,error:'clock_skew',serverTime:now};
  const entry=await this.#accessEntry(viewerId,edit.entry);
  if(!entry)return{ok:false,status:404,error:'incarnation_changed'};
  const reader=entry.owner===viewerId?null:{viewerId,generation:entry.generation};
  const incarnation=await entryIncarnation(edit.entry,entry.created,reader);
  if(edit.incarnation!==incarnation)return{ok:false,status:404,error:'incarnation_changed'};
  if((kind.kind==='label'||kind.kind==='account')&&entry.owner!==viewerId)return{ok:false,status:403,error:'scope_revoked'};
  const value=validateValue(kind.kind==='tag'?'tag':kind.kind,edit.value);
  if(kind.kind==='tag'){
   const org=await this.#db.prepare('SELECT document FROM personal_organization WHERE viewer_id=?1').bind(viewerId).first();
   const tags=org?(JSON.parse(org.document).tags??[]):[];
   // Tag membership cannot create or rename a tag definition (known gap).
   if(!tags.some(t=>t.id===kind.tagId))return{ok:false,status:422,error:'tag_missing'};
  }
  const guardValue=guardJson(guard,viewerId);
  const stamp={editedAt:edit.editedAt,device:edit.device,operation:edit.operation};
  const existing=await this.#winner(viewerId,edit.entry,edit.field);
  const envelope=w=>({owner:w.owner,entry:w.entry,incarnation,field:w.field,value:wireValue(w.field,w.value),editedAt:w.editedAt,device:w.device,operation:w.operation});
  if(existing){
   const cmp=stampCompare(stamp,existing);
   if(cmp<0)return{ok:true,winner:envelope(existing)};
   if(cmp===0)return JSON.stringify(existing.value)===JSON.stringify(value)?{ok:true,winner:envelope(existing)}:{ok:false,status:409,error:'inconsistent_operation'};
  }
  const record={ownerId:viewerId,entryId:edit.entry,field:edit.field,value,editedAt:edit.editedAt,device:edit.device,operation:edit.operation,recordedAt:now};
  if(kind.kind==='label'||kind.kind==='account'){
   const column=kind.kind==='label'?'label':'account_name';
   const active=`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=json_extract(?4,'$.deviceId') AND d.owner_id=?2 AND d.generation=json_extract(?4,'$.generation') AND s.generation=d.generation AND d.revoked_at IS NULL AND ${MA} AND d.client_kind IN ('web','android') AND d.created_at<=?3 AND d.expires_at>?3 AND json_extract(?4,'$.expiresAt')>?3)`;
   // Winner row and canonical write carry the SAME ownership+session guard
   // inside one batch: a revoked session or lost ownership commits neither.
   const guard={sql:`EXISTS(SELECT 1 FROM entries ge WHERE ge.entry_id=?2 AND ge.owner_id=?1) AND EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=json_extract(?10,'$.deviceId') AND d.owner_id=?1 AND d.generation=json_extract(?10,'$.generation') AND s.generation=d.generation AND d.revoked_at IS NULL AND ${MA} AND d.client_kind IN ('web','android') AND d.created_at<=?9 AND d.expires_at>?9 AND json_extract(?10,'$.expiresAt')>?9)`,bind:[now,guardValue]};
   const upsert=upsertStatement(this.#db,record,guard);
   // Canonical write applies only when THIS edit is the recorded winner.
   const apply=this.#db.prepare(`UPDATE entries SET ${column}=?5 WHERE entry_id=?1 AND owner_id=?2 AND ${column} IS NOT ?5 AND ${active} AND EXISTS(SELECT 1 FROM workspace_metadata_winners w WHERE w.owner_id=?2 AND w.entry_id=?1 AND w.field=?6 AND w.edited_at=?7 AND w.device=?8 AND w.operation=?9)`).bind(edit.entry,viewerId,now,guardValue,value,edit.field,edit.editedAt,edit.device,edit.operation);
   // Atomicity invariant, enforced by tx_assert rollback: after the batch the
   // canonical column equals the recorded winner, or NOTHING committed (no
   // commit-then-compensate, no winner visible without its canonical state).
   const assertStmt=this.#db.prepare(`INSERT INTO tx_assert SELECT CASE WHEN EXISTS(SELECT 1 FROM entries e WHERE e.entry_id=?1 AND e.owner_id=?2 AND e.${column} IS NOT (SELECT json_extract(w.value,'$') FROM workspace_metadata_winners w WHERE w.owner_id=?2 AND w.entry_id=?1 AND w.field=?3)) THEN 0 ELSE 1 END`).bind(edit.entry,viewerId,edit.field);
   let applied=false;
   try{const result=await this.#db.batch([upsert,apply,assertStmt]);applied=result[0].meta.changes>=1;}
   catch{applied=false;}
   if(!applied){const w=await this.#winner(viewerId,edit.entry,edit.field);return w?{ok:true,winner:envelope(w)}:{ok:false,status:404,error:'incarnation_changed'};}
   return{ok:true,winner:envelope({owner:viewerId,entry:edit.entry,field:edit.field,value,editedAt:edit.editedAt,device:edit.device,operation:edit.operation})};
  }
  // Viewer-private pinned/tag: the canonical document CAS commits a UNIQUE
  // per-attempt operation marker, and the winner upsert tests that exact
  // marker plus live session/access inside the same batch, so a rejected or
  // racing CAS commits no winner at all. tx_assert rolls the whole batch
  // back if the invariant (marker committed but our winner absent) ever
  // fails; there is no commit-then-compensate.
  for(let attempt=0;attempt<3;attempt++){
   const recorded=await this.#winner(viewerId,edit.entry,edit.field);
   if(recorded){
    const cmp=stampCompare(stamp,recorded);
    if(cmp<0)return{ok:true,winner:envelope(recorded)};
    if(cmp===0)return JSON.stringify(recorded.value)===JSON.stringify(value)?{ok:true,winner:envelope(recorded)}:{ok:false,status:409,error:'inconsistent_operation'};
   }
   const org=await this.#db.prepare('SELECT revision,document FROM personal_organization WHERE viewer_id=?1').bind(viewerId).first();
   const revision=org?org.revision:0,doc=org?JSON.parse(org.document):{tags:[],entries:[]};
   const entries=doc.entries.filter(e=>e.entryId!==edit.entry);
   const current=doc.entries.find(e=>e.entryId===edit.entry)??{entryId:edit.entry,pinned:false,tagIds:[]};
   const next={entryId:edit.entry,pinned:current.pinned,tagIds:[...current.tagIds]};
   if(kind.kind==='pinned')next.pinned=value;else if(value&&!next.tagIds.includes(kind.tagId))next.tagIds.push(kind.tagId);else if(!value)next.tagIds=next.tagIds.filter(t=>t!==kind.tagId);
   if(next.pinned||next.tagIds.length>0)entries.push(next);
   const document=JSON.stringify({tags:doc.tags,entries});
   const marker=crypto.randomUUID();
   const access=`EXISTS(SELECT 1 FROM entries ge WHERE ge.entry_id=?2 AND (ge.owner_id=?1 OR EXISTS(SELECT 1 FROM entry_readers gs WHERE gs.entry_id=ge.entry_id AND gs.recipient_id=?1 AND gs.revoked_at IS NULL)))`;
   const session=`EXISTS(SELECT 1 FROM device_sessions d ${MJ} JOIN account_security s ON s.owner_id=d.owner_id WHERE d.device_id=json_extract(?10,'$.deviceId') AND d.owner_id=?1 AND d.generation=json_extract(?10,'$.generation') AND s.generation=d.generation AND d.revoked_at IS NULL AND ${MA} AND d.client_kind IN ('web','android') AND d.created_at<=?9 AND d.expires_at>?9 AND json_extract(?10,'$.expiresAt')>?9)`;
   // The captured access generation is re-tested INSIDE the batch by both
   // the canonical CAS and the winner upsert: an exclusion or re-accept
   // landing between the incarnation read and the batch voids the edit
   // atomically instead of authorizing a stale-incarnation write.
   const expected=`COALESCE((SELECT g.generation FROM recipient_access_generations g WHERE g.entry_id=?2 AND g.recipient_id=?1),0)=?12`;
   const guard={sql:`EXISTS(SELECT 1 FROM personal_organization po WHERE po.viewer_id=?1 AND po.operation=?11) AND ${access} AND ${session} AND ${expected}`,bind:[now,guardValue,marker,entry.generation]};
   const statements=[
    this.#db.prepare(`INSERT INTO personal_organization(viewer_id,revision,document,updated_at) SELECT ?1,0,'{"tags":[],"entries":[]}',?2 WHERE ${sessionGuard(3,2)} ON CONFLICT(viewer_id) DO NOTHING`).bind(viewerId,now,guardValue),
    this.#db.prepare(`UPDATE personal_organization SET revision=revision+1,document=?2,updated_at=?3,operation=?7 WHERE viewer_id=?1 AND revision=?4 AND ${sessionGuard(5,3)} AND EXISTS(SELECT 1 FROM entries ge WHERE ge.entry_id=?6 AND (ge.owner_id=?1 OR EXISTS(SELECT 1 FROM entry_readers gs WHERE gs.entry_id=ge.entry_id AND gs.recipient_id=?1 AND gs.revoked_at IS NULL))) AND COALESCE((SELECT g.generation FROM recipient_access_generations g WHERE g.entry_id=?6 AND g.recipient_id=?1),0)=?8`).bind(viewerId,document,now,revision,guardValue,edit.entry,marker,entry.generation),
    upsertStatement(this.#db,record,guard),
    this.#db.prepare(`INSERT INTO tx_assert SELECT CASE WHEN EXISTS(SELECT 1 FROM personal_organization po WHERE po.viewer_id=?1 AND po.operation=?2) AND NOT EXISTS(SELECT 1 FROM workspace_metadata_winners w WHERE w.owner_id=?1 AND w.entry_id=?3 AND w.field=?4 AND w.edited_at=?5 AND w.device=?6 AND w.operation=?7) THEN 0 ELSE 1 END`).bind(viewerId,marker,edit.entry,edit.field,edit.editedAt,edit.device,edit.operation)
   ];
   try{
    const result=await this.#db.batch(statements);
    if(result[1].meta.changes>=1)return{ok:true,winner:envelope({owner:viewerId,entry:edit.entry,field:edit.field,value,editedAt:edit.editedAt,device:edit.device,operation:edit.operation})};
   }catch{
    // Invariant rollback: nothing committed; retry reads fresh state.
   }
   // Revision conflict or lost guard: retry with fresh state.
  }
  // Persistent CAS contention: nothing committed on any attempt. Report the
  // true recorded winner, if any, so the client converges on committed state.
  // A lost guard or voided incarnation is 404, not 409.
  const w=await this.#winner(viewerId,edit.entry,edit.field);
  if(w)return{ok:true,winner:envelope(w)};
  const again=await this.#accessEntry(viewerId,edit.entry);
  const still=again&&(await entryIncarnation(edit.entry,again.created,again.owner===viewerId?null:{viewerId,generation:again.generation}))===edit.incarnation;
  return still?{ok:false,status:409,error:'inconsistent_operation'}:{ok:false,status:404,error:'incarnation_changed'};
 }
 // Authenticated bootstrap: current incarnations, per-field winners and tag
 // definitions, with a revision derived from that CONTENT (never a fetch
 // counter) so parked client operations re-arm only on real change.
 async bootstrap(viewerId){
  identifier(viewerId);
  const maxEntries=this.#limits.entries,maxWinners=this.#limits.winners,maxBytes=this.#limits.bytes;
  const access='(e.owner_id=?1 OR EXISTS(SELECT 1 FROM entry_readers s WHERE s.entry_id=e.entry_id AND s.recipient_id=?1 AND s.revoked_at IS NULL))';
  // ONE batch = one SQLite/D1 transaction: entries (with their canonical
  // label/account display baseline), winners and the organization document are
  // read from a single consistent snapshot. Sequential awaited selects could
  // interleave with a committed edit and pair a new baseline with old winners.
  // LIMIT n+1 detects overflow: a bounded snapshot REFUSES (typed 413) rather
  // than silently truncating, so exactly-n rows is always valid and complete.
  const [entryRows,winnerRows,orgRows]=await this.#db.batch([
   this.#db.prepare(`SELECT e.entry_id AS entry,e.owner_id AS owner,e.created_at AS created,e.label AS label,e.account_name AS account,e.service_id AS serviceId,CASE WHEN e.service_id='custom-totp' THEN e.label ELSE s.name END AS serviceName,s.icon_key AS iconKey,e.catalog_id AS catalogId,e.issuer AS issuer,(t.entry_id IS NOT NULL) AS totp,t.digits AS digits,COALESCE((SELECT g.generation FROM recipient_access_generations g WHERE g.entry_id=e.entry_id AND g.recipient_id=?1),0) AS generation FROM entries e LEFT JOIN services s ON s.service_id=e.service_id LEFT JOIN totp_seeds t ON t.entry_id=e.entry_id AND t.owner_id=e.owner_id WHERE ${access} ORDER BY e.entry_id LIMIT ${maxEntries+1}`).bind(viewerId),
   this.#db.prepare(`SELECT w.owner_id AS owner,w.entry_id AS entry,w.field,w.value,w.edited_at AS editedAt,w.device,w.operation FROM workspace_metadata_winners w JOIN entries e ON e.entry_id=w.entry_id WHERE (w.owner_id=?1 AND ${access}) OR (w.field IN ('label','account') AND ${access}) ORDER BY w.entry_id,w.field LIMIT ${maxWinners+1}`).bind(viewerId),
   this.#db.prepare('SELECT revision,document FROM personal_organization WHERE viewer_id=?1').bind(viewerId)
  ]);
  const entries=entryRows.results,winners=winnerRows.results,org=orgRows.results[0]??null;
  if(entries.length>maxEntries)return{ok:false,status:413,error:'workspace_snapshot_too_large',bound:'entries',limit:maxEntries};
  if(winners.length>maxWinners)return{ok:false,status:413,error:'workspace_snapshot_too_large',bound:'winners',limit:maxWinners};
  const document=org?JSON.parse(org.document):{tags:[],entries:[]};
  const byEntry=new Map(entries.map(e=>[e.entry,[]]));
  for(const w of winners){if(!byEntry.has(w.entry))byEntry.set(w.entry,[]);byEntry.get(w.entry).push({field:w.field,value:wireValue(w.field,JSON.parse(w.value)),editedAt:w.editedAt,device:w.device,operation:w.operation});}
  const out=[];
  for(const e of entries){
   const role=e.owner===viewerId?'owner':'reader';
   const reader=role==='owner'?null:{viewerId,generation:e.generation};
   const incarnation=await entryIncarnation(e.entry,e.created,reader);
   // Full ManagedEntry descriptor from the SAME snapshot: display baseline
   // (label/account) plus source-backed identity (service/catalog/issuer/
   // digits/createdAt/totp), so clients never bind display values from an
   // unversioned snapshot read. Envelope owner is normalized to the viewing
   // workspace identity; canonical owner-shared rows stay keyed by the entry
   // owner in storage.
   out.push({entry:e.entry,role,incarnation,label:e.label,account:wireValue('account',e.account),serviceId:e.serviceId,serviceName:e.serviceName??null,iconKey:e.iconKey??null,catalogId:e.catalogId??null,issuer:e.issuer??null,createdAt:e.created,totp:!!e.totp,digits:e.digits??null,winners:(byEntry.get(e.entry)??[]).map(w=>({owner:viewerId,incarnation,...w}))});
  }
  const tags=document.tags??[];
  const basis=JSON.stringify({entries:out.map(e=>[e.entry,e.role,e.incarnation,e.label,e.account,e.serviceId,e.serviceName,e.iconKey,e.catalogId,e.issuer,e.createdAt,e.totp,e.digits,e.winners.map(w=>[w.field,w.editedAt,w.device,w.operation,JSON.stringify(w.value)])]),tags,organizationRevision:org?org.revision:0});
  // complete:true asserts the entries array is the FULL visible set: any
  // overflow already refused above, so exactly-maxEntries rows is complete.
  const body={revision:await digest(basis),serverTime:this.#clock(),entries:out,tags,limits:{entries:maxEntries,winners:maxWinners,bytes:maxBytes},complete:true};
  if(new TextEncoder().encode(JSON.stringify(body)).length>maxBytes)return{ok:false,status:413,error:'workspace_snapshot_too_large',bound:'bytes',limit:maxBytes};
  return body;
 }
 toString(){return 'WorkspaceMetadataStore(redacted)';}
}
