-- A Google sign-in may also leave an offline-code key grant (never an approver key). Such a grant has no passkey credential, so credential_id becomes
-- nullable. The table only ever holds grants of at most 120 seconds, so it is rebuilt empty.
DROP TABLE seed_sync_signin_grants;
CREATE TABLE seed_sync_signin_grants (
  grant_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL,
  device_id TEXT NOT NULL UNIQUE REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL CHECK (generation >= 0),
  credential_id TEXT,
  install_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  public_key_digest TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
