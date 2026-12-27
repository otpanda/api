-- 48-hour bin for deleted entries.
--
-- The user's rule (Authy shape): deleting an entry takes it out of every list at
-- once and it waits here for 48 hours with Restore. No delete-permanently step.
-- `entries` stays live-only, so every existing read (owner snapshot, recipients,
-- machine tokens, exports, batch import, service metadata) keeps its meaning and
-- a deleted entry is invisible because it is not there, not because each read
-- remembered to filter it.
--
-- Deleting cascades away 14 tables, including the TOTP seed and every share, so
-- the snapshot carries all of them: a row-only restore would bring back a name
-- with no secret and no sharing. snapshot is JSON:
--   {"entries":[{...}],"entry_shares":[{...}],...}
CREATE TABLE IF NOT EXISTS entry_bin (
  entry_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  deleted_at INTEGER NOT NULL CHECK(deleted_at >= 0),
  deleted_by TEXT NOT NULL,
  snapshot TEXT NOT NULL CHECK(json_valid(snapshot))
);

-- Bin listing is owner-scoped and newest first; the expiry bound is part of the
-- query, not only of the purge.
CREATE INDEX IF NOT EXISTS entry_bin_owner ON entry_bin(owner_id, deleted_at);
-- The hourly purge walks expired rows only.
CREATE INDEX IF NOT EXISTS entry_bin_expiry ON entry_bin(deleted_at);
