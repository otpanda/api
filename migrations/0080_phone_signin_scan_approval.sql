-- Instant QR sign-in: scanning the requester's QR with a signed-in phone IS the approval.
-- The delegation reuses the scanning session's verified lineage (its passkey credential, or kind 'provider'
-- for its Google identity link), not a number plus a fresh proof. Also adds phone_signin_requests.instant,
-- the mixed-version flag (0 = legacy number request). SQLite cannot relax a CHECK in place, so the
-- delegation table is rebuilt. Rows, ids and the exchange_redeemed_at marker are copied
-- unchanged: the old table is copied aside and dropped, the new table is created under the final name and
-- refilled, so deferred foreign keys from device_sessions are satisfied again before commit. phone_exchange_outcomes (ON DELETE CASCADE child) is copied aside first and
-- restored, the same precedent as 0075. device_sessions.delegation_id keeps its name-based
-- reference, which re-resolves when the new table takes the old name.
PRAGMA defer_foreign_keys = ON;
ALTER TABLE phone_signin_requests ADD COLUMN instant INTEGER NOT NULL DEFAULT 0 CHECK (instant IN (0,1));
CREATE TABLE _bak_phone_exchange_outcomes AS SELECT * FROM phone_exchange_outcomes;
CREATE TABLE _bak_phone_signin_delegations AS SELECT * FROM phone_signin_delegations;
DROP TABLE phone_exchange_outcomes;
DROP TABLE phone_signin_delegations;
CREATE TABLE phone_signin_delegations (
  delegation_id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL,
  approving_kind TEXT NOT NULL CHECK (approving_kind IN ('passkey','device-key','provider')),
  approving_credential_id TEXT,
  approving_key_id TEXT,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  exchange_redeemed_at INTEGER,
  approving_identity_id TEXT,
  CHECK ((approving_kind='passkey') = (approving_credential_id IS NOT NULL)),
  CHECK ((approving_kind='device-key') = (approving_key_id IS NOT NULL)),
  CHECK ((approving_kind='provider') = (approving_identity_id IS NOT NULL))
);
INSERT INTO phone_signin_delegations (delegation_id,request_id,owner_id,generation,approving_kind,approving_credential_id,approving_key_id,created_at,revoked_at,exchange_redeemed_at)
 SELECT delegation_id,request_id,owner_id,generation,approving_kind,approving_credential_id,approving_key_id,created_at,revoked_at,exchange_redeemed_at FROM _bak_phone_signin_delegations;
DROP TABLE _bak_phone_signin_delegations;
CREATE INDEX phone_signin_delegations_owner ON phone_signin_delegations(owner_id,revoked_at);
CREATE TABLE phone_exchange_outcomes(
 exchange_id TEXT PRIMARY KEY,
 delegation_id TEXT NOT NULL REFERENCES phone_signin_delegations(delegation_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
 challenge TEXT NOT NULL CHECK (length(challenge) = 43),
 redirect_uri TEXT NOT NULL,
 renewal_key TEXT NOT NULL,
 head_handle_id TEXT NOT NULL,
 sealed_outcome TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL
);
INSERT INTO phone_exchange_outcomes SELECT * FROM _bak_phone_exchange_outcomes;
CREATE INDEX phone_exchange_outcomes_expiry ON phone_exchange_outcomes(expires_at);
CREATE INDEX phone_exchange_outcomes_device ON phone_exchange_outcomes(device_id);
DROP TABLE _bak_phone_exchange_outcomes;
