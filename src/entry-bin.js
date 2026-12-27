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

const COLUMN = /^[A-Za-z0-9_]+$/;

// Read every row the delete will cascade away, while the entry is still there.
export async function snapshotEntry(db, entryId) {
  const entry = await db.prepare('SELECT * FROM entries WHERE entry_id=?1').bind(entryId).first();
  if (!entry) return null;
  const snapshot = { entries: [entry] };
  for (const table of ENTRY_BIN_TABLES) {
    const rows = await db.prepare(`SELECT * FROM ${table} WHERE entry_id=?1`).bind(entryId).all();
    snapshot[table] = rows.results ?? [];
  }
  return snapshot;
}

function insertFromRow(table, row) {
  const columns = Object.keys(row).filter(name => COLUMN.test(name));
  if (!columns.length) return null;
  const marks = columns.map((_, i) => `?${i + 1}`).join(',');
  return { sql: `INSERT INTO ${table}(${columns.join(',')}) VALUES(${marks}) ON CONFLICT DO NOTHING`, values: columns.map(name => row[name]) };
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
      const insert = insertFromRow(table, row);
      if (insert) statements.push(db.prepare(insert.sql).bind(...insert.values));
    }
  }
  return statements;
}

// Move an entry into the bin. Shared by every owner delete route, so no route can
// be the one that still deletes for good. Returns {deletedAt}, or null when the
// entry is not this owner's. The delete is guarded by mutation_revision so a
// share, token or seed that changes between the snapshot and the delete is never
// snapshotted stale; a raced pass leaves no bin row behind and tries once more.
export async function moveEntryToBin(db, { entryId, ownerId, deletedBy, now = Date.now() }) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const row = await db.prepare('SELECT mutation_revision AS revision FROM entries WHERE entry_id=?1 AND owner_id=?2').bind(entryId, ownerId).first();
    if (!row) return null;
    const snapshot = await snapshotEntry(db, entryId);
    if (!snapshot) continue;
    const result = await db.batch([
      db.prepare('INSERT INTO entry_bin(entry_id,owner_id,deleted_at,deleted_by,snapshot) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(entry_id) DO UPDATE SET owner_id=excluded.owner_id,deleted_at=excluded.deleted_at,deleted_by=excluded.deleted_by,snapshot=excluded.snapshot').bind(entryId, ownerId, now, deletedBy, JSON.stringify(snapshot)),
      db.prepare('DELETE FROM entries WHERE entry_id=?1 AND owner_id=?2 AND mutation_revision=?3').bind(entryId, ownerId, row.revision)
    ]);
    if (result[1].meta.changes >= 1) return { deletedAt: now };
    await db.prepare('DELETE FROM entry_bin WHERE entry_id=?1 AND owner_id=?2').bind(entryId, ownerId).run();
  }
  return false;
}

// Cleanup only. Restore and the bin listing enforce the window themselves.
export async function purgeEntryBin({ db, now = Date.now(), limit = 200 }) {
  const result = await db.prepare(`DELETE FROM entry_bin WHERE entry_id IN (SELECT entry_id FROM entry_bin WHERE deleted_at<=?1 ORDER BY deleted_at LIMIT ?2)`).bind(now - ENTRY_BIN_TTL_MS, limit).run();
  return result.meta.changes ?? 0;
}
