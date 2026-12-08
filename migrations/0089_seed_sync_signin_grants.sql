-- Offline device keys without a second passkey prompt.
-- A passkey sign-in that carries a device key to enroll (bound into the passkey challenge) leaves one single-use, short-lived grant for its own session.
-- The grant stands in for the passkey step-up that seed-sync enroll-begin otherwise asks for. The enrolled key remembers the session that enrolled it,
-- and revoking that session revokes the key.
ALTER TABLE seed_sync_keys ADD COLUMN enrolled_device_id TEXT;
CREATE INDEX seed_sync_keys_enrolled_device ON seed_sync_keys(enrolled_device_id) WHERE enrolled_device_id IS NOT NULL;
CREATE TABLE seed_sync_signin_grants (
  grant_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL,
  device_id TEXT NOT NULL UNIQUE REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL CHECK (generation >= 0),
  credential_id TEXT NOT NULL,
  install_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  public_key_digest TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
-- Session revoked -> the keys it enrolled are revoked in the same statement. Keys enrolled by a passkey step-up have no enrolled_device_id and are untouched.
CREATE TRIGGER device_sessions_revoke_enrolled_keys AFTER UPDATE OF revoked_at ON device_sessions
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
  UPDATE seed_sync_keys SET revoked_at = NEW.revoked_at, revoked_reason = 'remote' WHERE enrolled_device_id = NEW.device_id AND revoked_at IS NULL;
END;
