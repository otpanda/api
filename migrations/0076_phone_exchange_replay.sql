-- Phone-delegated browser exchange recovery. A phone-delegated web session redeems its one-use
-- exchange code in ONE transaction that also writes a sealed, exact-match outcome and the durable
-- redeemed marker, so a lost response is recovered by replaying the identical request.
-- The marker is durable (lives on the delegation, as long as the session it backs); outcome rows
-- hold only a sealed envelope that decrypts under the server cipher with this row's context.
ALTER TABLE phone_signin_delegations ADD exchange_redeemed_at INTEGER;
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
CREATE INDEX phone_exchange_outcomes_expiry ON phone_exchange_outcomes(expires_at);
CREATE INDEX phone_exchange_outcomes_device ON phone_exchange_outcomes(device_id);
