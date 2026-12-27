// The 48-hour bin behind "Recently deleted".
//
// Owner delete moves an entry here and removes it from `entries`; restore puts it
// back. `entries` stays live-only on purpose: the deleted entry is invisible to
// the owner, to recipients and to machine tokens because the row is gone, so none
// of the existing reads needs a new condition it could forget.
//
// Deleting cascades away every child row, so the snapshot carries them all. A
// restore that replayed only the entry would bring back a name with no secret and
// no sharing. The list below is asserted against the schema by
// test/entry-bin-soft-delete.test.js: a table that references entries and is not
// here (or on the documented exclusion list) fails the suite.
export const ENTRY_BIN_TTL_MS = 48 * 60 * 60 * 1000;

// Its own invocation, on its own query allowance, so the purge cannot crowd out
// realtime delivery or the seed-sync notices. Off the hour and off the quarter
// hour so it does not queue behind them.
export const ENTRY_BIN_PURGE_CRON = '23 * * * *';
export const ENTRY_BIN_PURGE_BATCH = 200;

// Child tables with a foreign key to entries and ON DELETE CASCADE, in the order
// a restore may insert them (all depend only on entries, so order is cosmetic).
export const ENTRY_BIN_TABLES = [
  'assignment_rules',
  'incoming_codes',
  'entry_shares',
  'entry_tokens',
  'service_routes',
  'personal_copy_days',
  'totp_seeds',
  'access_grant_entries',
  'machine_profile_entries',
  'access_invite_entries',
  'recipient_entry_exclusions',
  'workspace_metadata_winners',
  'recipient_access_generations',
  'entry_domain_associations'
];

// Referencing tables deliberately left out of the snapshot, with the reason.
// A new table must land here consciously, not by omission.
export const ENTRY_BIN_EXCLUSIONS = {
  // A view over entry_shares and the access tables, so it is rebuilt by their rows.
  entry_readers: 'view',
  // Realtime fan-out: a delete already notifies devices, and a restore fires the
  // existing insert trigger. Outbox rows are transport, not entry state.
  realtime_outbox: 'transport',
  // The per-viewer tags/pins document has no foreign key to entries: deleting an
  // entry leaves it in place, so a restore brings the tags and pins back with no
  // snapshot work. Covered by the equality test.
  personal_organization: 'no foreign key'
};

// Every column of every snapshotted table, so the snapshot can be built by SQL
// inside the same transaction as the delete rather than by reads that could race a
// writer. A column added to one of these tables has to be added here too;
// test/entry-bin-soft-delete.test.js compares the snapshot against the live schema
// and fails when one is missing.
export const ENTRY_BIN_COLUMNS = {
  entries: ['entry_id','owner_id','service_id','label','created_at','account_name','mutation_revision','catalog_id','issuer'],
  assignment_rules: ['rule_id','owner_id','source_id','entry_id','sender','account_hint','created_at'],
  incoming_codes: ['owner_id','event_id','source_id','entry_id','envelope','received_at','expires_at','assignment','sender_envelope','template_fp'],
  entry_shares: ['entry_id','recipient_id','allow_automation','created_at','revoked_at'],
  entry_tokens: ['token_id','token_digest','actor_id','entry_id','client_id','created_at','expires_at','revoked_at'],
  service_routes: ['route_id','owner_id','service_id','source_id','origin_kind','origin_value','entry_id','account_hint','phrase','created_at','template_fp','saved_template_fp','paused_at'],
  personal_copy_days: ['viewer_id','entry_id','day','copies'],
  totp_seeds: ['owner_id','entry_id','envelope','created_at','updated_at','seed_version','algorithm','digits','period','seed_bytes'],
  access_grant_entries: ['grant_id','entry_id'],
  machine_profile_entries: ['profile_id','entry_id'],
  access_invite_entries: ['invite_id','entry_id'],
  recipient_entry_exclusions: ['recipient_id','entry_id','created_at'],
  workspace_metadata_winners: ['owner_id','entry_id','field','value','edited_at','device','operation','recorded_at'],
  recipient_access_generations: ['recipient_id','entry_id','generation'],
  entry_domain_associations: ['viewer_id','entry_id']
};


// Columns SQLite stores as BLOB. json_object() refuses a BLOB ("JSON cannot hold
// BLOB values"), so the snapshot carries these as hex and the restore turns them
// back into bytes. A schema test fails if a BLOB column appears here unmapped.
export const ENTRY_BIN_BLOBS = {
  entry_tokens: ['token_digest']
};

const blobColumns = (table) => new Set(ENTRY_BIN_BLOBS[table] ?? []);

const jsonObject = (table) => {
  const blobs = blobColumns(table);
  return `json_object(${ENTRY_BIN_COLUMNS[table].map(name => `'${name}',${blobs.has(name) ? `hex(${name})` : name}`).join(',')})`;
};

// The snapshot as one SQL expression over the entry being deleted. Each child is a
// correlated subquery read inside the same statement as the delete, so nothing can
// be written between the two: there is no window left to miss.
export function snapshotJsonSql() {
  const parts = [`'entries',json_array(${jsonObject('entries')})`];
  for (const table of ENTRY_BIN_TABLES) {
    // json(...) keeps the child array a JSON value; without it json_object would
    // embed the text and the snapshot would carry strings instead of rows.
    parts.push(`'${table}',json(COALESCE((SELECT json_group_array(${jsonObject(table)}) FROM ${table} WHERE entry_id=?1),'[]'))`);
  }
  return `json_object(${parts.join(',')})`;
}

const COLUMN = /^[A-Za-z0-9_]+$/;

function fromHex(text) {
  if (typeof text !== 'string' || text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) return null;
  const bytes = new Uint8Array(text.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function insertFromRow(table, row) {
  const columns = Object.keys(row).filter(name => COLUMN.test(name));
  if (!columns.length) return null;
  const blobs = blobColumns(table);
  const marks = columns.map((_, i) => `?${i + 1}`).join(',');
  // BLOB columns travelled as hex, so they go back as bytes; anything else is
  // already the value the column held.
  const values = columns.map(name => (blobs.has(name) ? fromHex(row[name]) : row[name]));
  return { sql: `INSERT INTO ${table}(${columns.join(',')}) VALUES(${marks}) ON CONFLICT DO NOTHING`, values };
}

// Statements that put a snapshotted entry back, entry row first so the children's
// foreign keys hold. Each statement tolerates a row that is already there, so a
// restore that raced another one is harmless.
export function restoreStatements(db, snapshot) {
  const statements = [];
  for (const row of snapshot.entries ?? []) {
    const insert = insertFromRow('entries', row);
    if (insert) statements.push(db.prepare(insert.sql).bind(...insert.values));
  }
  for (const table of ENTRY_BIN_TABLES) {
    for (const row of snapshot[table] ?? []) {
      if (!row || typeof row !== 'object') continue;
      const insert = insertFromRow(table, row);
      if (insert) statements.push(db.prepare(insert.sql).bind(...insert.values));
    }
  }
  return statements;
}

// Move an entry into the bin. Shared by every owner delete route, so no route can
// be the one that still deletes for good. Returns {deletedAt}, or null when the
// entry is not this owner's, or false when a concurrent write beat it.
//
// The snapshot and the delete are one transaction. The insert reads the entry and
// every child row through SQL subqueries (snapshotJsonSql), and both statements
// carry the same mutation_revision, so a write that lands between the caller's read
// and this batch makes both no-op instead of snapshotted stale. That closes the gap
// #253 described: no child table has to bump the revision for the snapshot to be
// exact, because the snapshot is taken by the delete itself.
//
// A failed delete must never remove another writer's snapshot: two deletes racing
// mean one of them removed the row, and that winner's bin row is the only copy of
// the secret. So the rollback only runs while the entry is still live.
export async function moveEntryToBin(db, { entryId, ownerId, deletedBy, now = Date.now(), guard }) {
  const guardSql = guard?.sql ?? '';
  const guardArgs = guard?.args ?? [];
  for (let attempt = 0; attempt < 2; attempt++) {
    const row = await db.prepare('SELECT mutation_revision AS revision FROM entries WHERE entry_id=?1 AND owner_id=?2').bind(entryId, ownerId).first();
    if (!row) return null;
    const result = await db.batch([
      db.prepare(`INSERT INTO entry_bin(entry_id,owner_id,deleted_at,deleted_by,snapshot) SELECT ?1,?2,?3,?4,${snapshotJsonSql()} FROM entries WHERE entry_id=?1 AND owner_id=?2 AND mutation_revision=?5 ON CONFLICT(entry_id) DO UPDATE SET owner_id=excluded.owner_id,deleted_at=excluded.deleted_at,deleted_by=excluded.deleted_by,snapshot=excluded.snapshot`).bind(entryId, ownerId, now, deletedBy, row.revision),
      db.prepare(`DELETE FROM entries WHERE entry_id=?1 AND owner_id=?2 AND mutation_revision=?3${guardSql}`).bind(entryId, ownerId, row.revision, ...guardArgs)
    ]);
    if (result[1].meta.changes >= 1) return { deletedAt: now };
    // Our delete did not happen. Remove our bin row only while the entry is still
    // live: if it is gone, another delete won and its snapshot must survive. This
    // relies on the batch being one transaction (D1 runs a batch atomically), so
    // the row we remove is the one we just wrote and not a snapshot in flight.
    await db.prepare('DELETE FROM entry_bin WHERE entry_id=?1 AND owner_id=?2 AND EXISTS(SELECT 1 FROM entries WHERE entry_id=?1)').bind(entryId, ownerId).run();
  }
  return false;
}

// Cleanup only. Restore and the bin listing enforce the window themselves.
export async function purgeEntryBin({ db, now = Date.now(), limit = 200 }) {
  const result = await db.prepare(`DELETE FROM entry_bin WHERE entry_id IN (SELECT entry_id FROM entry_bin WHERE deleted_at<=?1 ORDER BY deleted_at LIMIT ?2)`).bind(now - ENTRY_BIN_TTL_MS, limit).run();
  return result.meta.changes ?? 0;
}
