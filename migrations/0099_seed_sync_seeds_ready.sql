-- When the server finished serving this install the whole code set.
--
-- "Works offline" is the server's answer, not a claim the client makes about
-- itself: a session works offline while it holds an active seed-sync key that
-- has been served every code its install needs. The client says so with a
-- key-signed seed-sync/ready after custody published the whole set in one
-- atomic save, so a half-published install never shows the tag. It sends it
-- after EVERY completed whole-set publish, not only the first setup, so the tag
-- also comes back after a later pull that finished the job.
--
-- There is deliberately no backfill. last_used_at is stamped at snapshot finish,
-- which happens before any seed is served, so it cannot tell an install that
-- completed its setup from one that only looked. A key that was enrolled before
-- this column existed is tagged by its next completed publish, which the app
-- sends unconditionally; nothing is inferred from history.
ALTER TABLE seed_sync_keys ADD COLUMN seeds_ready_at INTEGER;

-- One more purpose: the signed finish that marks the install's setup complete. SQLite cannot alter a CHECK, so the
-- challenge table is rebuilt the same way as the audit table below, keeping every row and both indexes.
CREATE TABLE seed_sync_challenges_next (
  challenge_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  key_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  install_id TEXT,
  generation INTEGER NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('seed-sync-enroll','seed-sync-snapshot','seed-sync-batch','seed-sync-revoke','seed-sync-status','seed-sync-ready')),
  epoch INTEGER,
  nonce TEXT NOT NULL,
  action_digest TEXT,
  public_jwk TEXT,
  credential_id TEXT,
  ephemeral_key TEXT,
  entries TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  install_key_count INTEGER,
  predecessor_key_id TEXT
);

INSERT INTO seed_sync_challenges_next(challenge_id,secret_digest,owner_id,key_id,device_id,install_id,generation,purpose,epoch,nonce,action_digest,public_jwk,credential_id,ephemeral_key,entries,created_at,expires_at,used_at,install_key_count,predecessor_key_id)
  SELECT challenge_id,secret_digest,owner_id,key_id,device_id,install_id,generation,purpose,epoch,nonce,action_digest,public_jwk,credential_id,ephemeral_key,entries,created_at,expires_at,used_at,install_key_count,predecessor_key_id FROM seed_sync_challenges;

DROP TABLE seed_sync_challenges;

ALTER TABLE seed_sync_challenges_next RENAME TO seed_sync_challenges;

CREATE INDEX seed_sync_challenges_key ON seed_sync_challenges(key_id, expires_at);
CREATE INDEX seed_sync_challenges_expiry ON seed_sync_challenges(expires_at);

-- The audit trail had no way to record the two things that happen to a key
-- without changing its revocation: a sign-in moving the session link onto it
-- ('linked', written since 0089 and silently dropped by the old CHECK) and the
-- install completing its setup ('ready'). SQLite cannot alter a CHECK, so the
-- table is rebuilt with the same shape and every existing row kept.
CREATE TABLE seed_sync_events_next (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  key_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('enrolled','revoked','denied','linked','ready')),
  reason TEXT,
  created_at INTEGER NOT NULL
);

INSERT INTO seed_sync_events_next(event_id,owner_id,key_id,kind,reason,created_at)
  SELECT event_id,owner_id,key_id,kind,reason,created_at FROM seed_sync_events ORDER BY event_id;

DROP TABLE seed_sync_events;

ALTER TABLE seed_sync_events_next RENAME TO seed_sync_events;

CREATE INDEX seed_sync_events_owner ON seed_sync_events(owner_id, created_at);
