-- Per-field workspace metadata winners (owner-shared label/account,
-- viewer-private pinned/tag membership). Latest edit wins by lexicographic
-- (edited_at, device, operation); winner rows keep the ORIGINAL edit stamp and
-- are never restamped, so a delayed offline arrival can never beat a newer
-- online write. Canonical columns (entries.label/account_name,
-- personal_organization.document) are written from winner values in the same
-- transaction as the winning write. No route is mounted by this migration.
CREATE TABLE IF NOT EXISTS workspace_metadata_winners (
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  entry_id TEXT NOT NULL REFERENCES entries(entry_id) ON DELETE CASCADE,
  field TEXT NOT NULL,
  value TEXT NOT NULL CHECK(json_valid(value)),
  edited_at INTEGER NOT NULL CHECK(edited_at >= 0),
  device TEXT NOT NULL,
  operation TEXT NOT NULL,
  recorded_at INTEGER NOT NULL CHECK(recorded_at >= 0),
  PRIMARY KEY (owner_id, entry_id, field)
);
CREATE INDEX IF NOT EXISTS workspace_metadata_winners_entry ON workspace_metadata_winners(entry_id);
-- Unique operation marker on the canonical organization row: a revision CAS
-- writes it only on success, and every winner write in the same batch tests
-- THAT exact marker, so a rejected or racing CAS can never commit a winner
-- (no revision probe, no commit-then-compensate).
ALTER TABLE personal_organization ADD COLUMN operation TEXT;
-- Durable monotonic per-viewer-entry access generation. Advanced atomically
-- on each exclusion and each re-accept (share upsert or invite acceptance),
-- so a recipient's incarnation never collides across an exclusion/reaccept
-- cycle, even inside one millisecond. Absent row = generation 0.
CREATE TABLE IF NOT EXISTS recipient_access_generations (
  recipient_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  entry_id TEXT NOT NULL REFERENCES entries(entry_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL CHECK(generation >= 0),
  PRIMARY KEY(recipient_id, entry_id)
);
