-- Durable exact-request logout receipt. A completed signed logout (spend + revoke)
-- records the exact request identity here so a lost 204 can still settle the client
-- journal for the account's lifetime: the identical signed request (challenge digest,
-- device, expiry and a signature re-verified against the stored key) replays 204 even
-- after the 60s challenge TTL and after scheduled cleanup reclaims the challenge and
-- device rows. No TTL and NO FK to the cleaned device/challenge rows; the row dies
-- only with the account. One row per completed device logout operation (challenge_id
-- is the spent nonce); replays and failed spends never write. UNIQUE(device_id) is the
-- schema backstop for that invariant: a concurrent DISTINCT challenge whose spend wins
-- the race but whose revoke loses it (same-millisecond revoked_at stamp) violates this
-- constraint, aborting its whole batch so its spend rolls back too, and the loser
-- settles false via logoutReceipt like any non-completed request.
CREATE TABLE IF NOT EXISTS native_logout_receipts (
 challenge_id TEXT PRIMARY KEY,
 secret_digest TEXT NOT NULL CHECK(length(secret_digest)=64),
 device_id TEXT NOT NULL UNIQUE,
 public_key TEXT NOT NULL,
 expires_at INTEGER NOT NULL,
 used_at INTEGER NOT NULL,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE
);
