-- The sign-in grant is bound to a secret the app holds in memory, not to a device key. The app sends only the secret's SHA-256 with the sign-in
-- (it goes into the passkey challenge), then, after sign-in, prepares its key as it always did and spends the grant with the secret and the key.
-- A stolen access token cannot plant a key without the secret. The key id is recorded at spend time. The table only holds grants of at most 120 s.
DROP TABLE seed_sync_signin_grants;
CREATE TABLE seed_sync_signin_grants (
  grant_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL,
  device_id TEXT NOT NULL UNIQUE REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL CHECK (generation >= 0),
  credential_id TEXT,
  secret_hash TEXT NOT NULL,
  key_id TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
