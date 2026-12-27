import {moveEntryToBin} from './entry-bin.js';
// Authorization always consults current ownership and membership. A token
// must never cache a sharing decision, including allow_automation.
export class EntryAccess {
  constructor(db, sourceEntries) { this.db=db; this.store=sourceEntries; }
  async owner(entryId) {
    return (await this.db.prepare('SELECT owner_id FROM entries WHERE entry_id = ?1').bind(entryId).first())?.owner_id;
  }
  async share(actorId, entryId, recipientId, {allowAutomation=false}={}, now=Date.now()) {
    if(typeof allowAutomation!=='boolean' || actorId===recipientId)throw new TypeError('Explicit recipient and automation permission required');
    const statements=[this.db.prepare('INSERT INTO entry_shares (entry_id,recipient_id,allow_automation,created_at,revoked_at) SELECT ?1,?2,?3,?4,NULL WHERE EXISTS (SELECT 1 FROM entries WHERE entry_id = ?1 AND owner_id = ?5) ON CONFLICT(entry_id,recipient_id) DO UPDATE SET allow_automation=excluded.allow_automation, created_at=excluded.created_at, revoked_at=NULL').bind(entryId,recipientId,allowAutomation?1:0,now,actorId),
     // Every successful (re)share advances the recipient's durable access
     // generation (created_at binds this exact upsert), so a revoke+re-share
     // cycle, even within one millisecond, voids stale incarnations.
     this.db.prepare('INSERT INTO recipient_access_generations(recipient_id,entry_id,generation) SELECT ?2,?1,1 WHERE EXISTS(SELECT 1 FROM entry_shares s WHERE s.entry_id=?1 AND s.recipient_id=?2 AND s.created_at=?3) ON CONFLICT(recipient_id,entry_id) DO UPDATE SET generation=generation+1').bind(entryId,recipientId,now)];
    if(!allowAutomation)statements.push(this.db.prepare('UPDATE entry_tokens SET revoked_at = COALESCE(revoked_at,?1) WHERE entry_id = ?2 AND actor_id = ?3 AND EXISTS (SELECT 1 FROM entries WHERE entry_id = ?2 AND owner_id = ?4)').bind(now,entryId,recipientId,actorId));
    const results=await this.db.batch(statements);
    return results[0].meta.changes>=1;
  }
  async revoke(actorId,entryId,recipientId,now=Date.now()) {
    const results=await this.db.batch([
      this.db.prepare('UPDATE entry_shares SET revoked_at = COALESCE(revoked_at,?1) WHERE entry_id = ?2 AND recipient_id = ?3 AND EXISTS (SELECT 1 FROM entries WHERE entry_id = ?2 AND owner_id = ?4)').bind(now,entryId,recipientId,actorId),
      this.db.prepare('UPDATE entry_tokens SET revoked_at = COALESCE(revoked_at,?1) WHERE entry_id = ?2 AND actor_id = ?3 AND EXISTS (SELECT 1 FROM entries WHERE entry_id = ?2 AND owner_id = ?4)').bind(now,entryId,recipientId,actorId),
    ]);
    return results[0].meta.changes>=1;
  }
  async canRead(actorId,entryId,{automation=false}={}) {
    const owner=await this.owner(entryId);
    if(!owner)return false;
    if(owner===actorId)return true;
    // Canonical policy: legacy per-entry shares and account grants are both rows of entry_readers.
    const row=await this.db.prepare('SELECT 1 AS ok FROM entry_readers WHERE entry_id = ?1 AND recipient_id = ?2 AND (?3 = 0 OR allow_automation = 1) LIMIT 1').bind(entryId,actorId,automation?1:0).first();
    return Boolean(row);
  }
  async latest(actorId,entryId,now,{automation=false}={}) {
    if(!await this.canRead(actorId,entryId,{automation}))return undefined;
    const owner=await this.owner(entryId);
    const result=await this.store.latestOwned(owner,entryId,now);
    // Re-check after async decrypt so a concurrent revocation during the
    // read cannot return a code based solely on stale membership state.
    if(!await this.canRead(actorId,entryId,{automation}))return undefined;
    return result;
  }
  async activeRecent(actorId,now){return this.store.activeForActor(actorId,now);}
  async updateEntry(actorId,entryId,label,now=Date.now()) {
    if(typeof label!=='string'||!label.trim()||label.length>120)throw new TypeError('Bounded label required');
    label=label.trim();
    if(/[\x00-\x1f\x7f]/.test(label))throw new TypeError('Canonical label required');
    // Per-field winner compatibility: record the server stamp and align the
    // canonical column with the winner in one transaction, matching
    // entry-manage-http. Server stamps bump only past prior server stamps.
    const prior=await this.db.prepare(`SELECT edited_at AS editedAt,device FROM workspace_metadata_winners WHERE owner_id=?1 AND entry_id=?2 AND field='label'`).bind(actorId,entryId).first();
    const stampAt=prior&&prior.device==='server'&&prior.editedAt>=now?prior.editedAt+1:now,operation=crypto.randomUUID();
    const NEWER=`(excluded.edited_at>workspace_metadata_winners.edited_at)OR(excluded.edited_at=workspace_metadata_winners.edited_at AND excluded.device>workspace_metadata_winners.device)OR(excluded.edited_at=workspace_metadata_winners.edited_at AND excluded.device=workspace_metadata_winners.device AND excluded.operation>workspace_metadata_winners.operation)`;
    const owner='EXISTS(SELECT 1 FROM entries e WHERE e.entry_id=?2 AND e.owner_id=?3)';
    const r=await this.db.batch([
      this.db.prepare('UPDATE entries SET label = ?1 WHERE entry_id = ?2 AND owner_id = ?3').bind(label,entryId,actorId),
      this.db.prepare(`INSERT INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at) SELECT ?3,?2,'label',?4,?5,'server',?6,?5 WHERE ${owner} ON CONFLICT(owner_id,entry_id,field) DO UPDATE SET value=excluded.value,edited_at=excluded.edited_at,device=excluded.device,operation=excluded.operation,recorded_at=excluded.recorded_at WHERE ${owner} AND ${NEWER}`).bind(label,entryId,actorId,JSON.stringify(label),stampAt,operation),
      this.db.prepare(`UPDATE entries SET label=json_extract((SELECT w.value FROM workspace_metadata_winners w WHERE w.owner_id=?3 AND w.entry_id=?2 AND w.field='label'),'$') WHERE entry_id=?2 AND owner_id=?3 AND EXISTS(SELECT 1 FROM workspace_metadata_winners w WHERE w.owner_id=?3 AND w.entry_id=?2 AND w.field='label') AND label IS NOT json_extract((SELECT w.value FROM workspace_metadata_winners w WHERE w.owner_id=?3 AND w.entry_id=?2 AND w.field='label'),'$')`).bind(label,entryId,actorId)
    ]);
    return r[0].meta.changes>=1||r[2].meta.changes>=1;
  }
  async deleteEntry(actorId,entryId,now=Date.now()) {
    // Not a removal: the entry moves to the 48-hour bin, so a delete from the web
    // app is as recoverable as one from the phone. This route used to delete for
    // good, which would have made the user's undo promise a half-truth.
    const moved=await moveEntryToBin(this.db,{entryId,ownerId:actorId,deletedBy:'web',now});return Boolean(moved);
  }
}
