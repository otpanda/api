-- Durable exchange-outcome receipts (contract v3): one row per completed one-use code exchange.
-- The claim moves in place (claimed_at/claim_nonce) so the commit batch is one atomic unit and a
-- lost response is recovered by replaying the identical request. Receipts carry no secrets: the
-- sealed enrollment-grant envelope decrypts only under the server cipher with this row's context.
ALTER TABLE native_exchanges ADD claimed_at INTEGER;
ALTER TABLE native_exchanges ADD claim_nonce TEXT;
CREATE TABLE native_exchange_outcomes(
 exchange_id TEXT PRIMARY KEY,
 secret_digest TEXT NOT NULL,
 challenge TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 renewal_key TEXT NOT NULL,
 device_id TEXT NOT NULL,
 client_kind TEXT NOT NULL,
 owner_id TEXT NOT NULL,
 grant_state TEXT NOT NULL CHECK(grant_state IN('none','delivered','unavailable')),
 grant_id TEXT,
 grant_sealed TEXT,
 grant_expires_at INTEGER,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL);
