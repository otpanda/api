-- Durable exact-request receipt for the first-passkey enrollment finish. A committed
-- finish (grant consumed + credential registered in the same batch) records the exact
-- ceremony identity here so a lost {status:'registered'} can still settle the client
-- journal: ONLY the identical request (same ceremony token id+secret, same grant
-- id+secret digest, same owner/device/generation, same credential id and the exact
-- response digest) replays the stored result, and only while the grant-bound device
-- session, its Google provider link, the account security generation and the
-- registered credential all remain live. An unknown or changed request is the same
-- generic refusal as before; the receipt never registers anything by itself, never
-- extends the original grant's validity, and dies at its bounded 30-day horizon
-- (aligned with the native exchange outcome receipts) via the usual cleanup sweep.
CREATE TABLE IF NOT EXISTS first_passkey_receipts (
 challenge_id TEXT NOT NULL,
 secret_digest TEXT NOT NULL CHECK(length(secret_digest)=64),
 grant_id TEXT NOT NULL,
 grant_digest TEXT NOT NULL CHECK(length(grant_digest)=64),
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 session_device_id TEXT NOT NULL,
 generation INTEGER NOT NULL,
 credential_id TEXT NOT NULL,
 request_digest TEXT NOT NULL CHECK(length(request_digest)=64),
 result_json TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at AND expires_at-created_at<=2592000000),
 PRIMARY KEY(challenge_id, secret_digest)
);
CREATE INDEX IF NOT EXISTS first_passkey_receipts_expiry ON first_passkey_receipts(expires_at);
