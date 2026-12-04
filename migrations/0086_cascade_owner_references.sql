-- Audit #198 finding 3 (the safe part): four short-lived tables kept an owner_id with no
-- foreign key, so deleting an account left their rows behind and nothing noticed. Each
-- now cascades from accounts. SQLite cannot add a foreign key in place, so each table
-- is copied aside, dropped, recreated and refilled; rows whose owner is already gone are
-- not copied (they are the leftovers this fixes). No other table references any of them.
-- Left alone on purpose: passkey_signups.owner_id (the id is minted before the account
-- exists), gmail_op.owner_id (documented: an account delete must not erase a block),
-- realtime_outbox/realtime_activity.account_id (queue and counters).

CREATE TABLE _bak_recovery_code_jobs AS SELECT * FROM recovery_code_jobs;
DROP TABLE recovery_code_jobs;
CREATE TABLE recovery_code_jobs (
 job_id TEXT PRIMARY KEY,
 owner_id TEXT REFERENCES accounts(owner_id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('recovery-request','recovery-complete','decoy')),
 binding_digest TEXT NOT NULL,
 envelope TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 6),
 next_attempt_at INTEGER NOT NULL DEFAULT 0,
 claimed_until INTEGER NOT NULL DEFAULT 0,
 delivered_at INTEGER,
 failed_at INTEGER,
 failure TEXT CHECK(failure IS NULL OR failure IN ('expired','attempts','stale')),
 generation INTEGER,
 superseded_at INTEGER,
 code_id TEXT,
 CHECK(failed_at IS NULL OR delivered_at IS NULL),
 CHECK((failed_at IS NULL)=(failure IS NULL)),
 CHECK((kind='decoy')=(owner_id IS NULL)),
 CHECK(kind='decoy' OR code_id IS NOT NULL)
);
CREATE INDEX recovery_code_jobs_pending ON recovery_code_jobs(next_attempt_at) WHERE delivered_at IS NULL;
CREATE INDEX recovery_code_jobs_expiry ON recovery_code_jobs(expires_at);
INSERT INTO recovery_code_jobs(job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at,attempts,next_attempt_at,claimed_until,delivered_at,failed_at,failure,generation,superseded_at,code_id) SELECT job_id,owner_id,kind,binding_digest,envelope,created_at,expires_at,attempts,next_attempt_at,claimed_until,delivered_at,failed_at,failure,generation,superseded_at,code_id FROM _bak_recovery_code_jobs WHERE (owner_id IS NULL OR owner_id IN (SELECT owner_id FROM accounts));
DROP TABLE _bak_recovery_code_jobs;

CREATE TABLE _bak_device_key_receipts AS SELECT * FROM device_key_receipts;
DROP TABLE device_key_receipts;
CREATE TABLE device_key_receipts(
 challenge_id TEXT PRIMARY KEY,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 session_device_id TEXT NOT NULL,
 key_id TEXT NOT NULL,
 purpose TEXT NOT NULL,
 action_digest TEXT NOT NULL CHECK(length(action_digest)=64),
 secret_digest TEXT NOT NULL CHECK(length(secret_digest)=64),
 binding_digest TEXT NOT NULL CHECK(length(binding_digest)=64),
 result_json TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at AND expires_at-created_at<=600000)
);
CREATE INDEX device_key_receipts_expiry ON device_key_receipts(expires_at);
INSERT INTO device_key_receipts(challenge_id,owner_id,session_device_id,key_id,purpose,action_digest,secret_digest,binding_digest,result_json,created_at,expires_at) SELECT challenge_id,owner_id,session_device_id,key_id,purpose,action_digest,secret_digest,binding_digest,result_json,created_at,expires_at FROM _bak_device_key_receipts WHERE (owner_id IN (SELECT owner_id FROM accounts));
DROP TABLE _bak_device_key_receipts;

CREATE TABLE _bak_native_exchange_outcomes AS SELECT * FROM native_exchange_outcomes;
DROP TABLE native_exchange_outcomes;
CREATE TABLE native_exchange_outcomes(
 exchange_id TEXT PRIMARY KEY,
 secret_digest TEXT NOT NULL,
 challenge TEXT NOT NULL,
 redirect_uri TEXT NOT NULL,
 renewal_key TEXT NOT NULL,
 device_id TEXT NOT NULL,
 client_kind TEXT NOT NULL,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 grant_state TEXT NOT NULL CHECK(grant_state IN('none','delivered','unavailable')),
 grant_id TEXT,
 grant_sealed TEXT,
 grant_expires_at INTEGER,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL);
INSERT INTO native_exchange_outcomes(exchange_id,secret_digest,challenge,redirect_uri,renewal_key,device_id,client_kind,owner_id,grant_state,grant_id,grant_sealed,grant_expires_at,created_at,expires_at) SELECT exchange_id,secret_digest,challenge,redirect_uri,renewal_key,device_id,client_kind,owner_id,grant_state,grant_id,grant_sealed,grant_expires_at,created_at,expires_at FROM _bak_native_exchange_outcomes WHERE (owner_id IN (SELECT owner_id FROM accounts));
DROP TABLE _bak_native_exchange_outcomes;

CREATE TABLE _bak_realtime_tickets AS SELECT * FROM realtime_tickets;
DROP TABLE realtime_tickets;
CREATE TABLE realtime_tickets (
  ticket_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
  close_at INTEGER NOT NULL CHECK (close_at > created_at)
);
CREATE INDEX realtime_tickets_device ON realtime_tickets(device_id, expires_at);
CREATE INDEX realtime_tickets_expiry ON realtime_tickets(expires_at);
CREATE TRIGGER realtime_ticket_activity AFTER INSERT ON realtime_tickets BEGIN
  INSERT INTO realtime_activity(account_id,last_ticket_at) VALUES (NEW.owner_id,NEW.created_at)
  ON CONFLICT(account_id) DO UPDATE SET last_ticket_at=max(last_ticket_at,excluded.last_ticket_at);
END;
INSERT INTO realtime_tickets(ticket_id,secret_digest,owner_id,device_id,generation,created_at,expires_at,close_at) SELECT ticket_id,secret_digest,owner_id,device_id,generation,created_at,expires_at,close_at FROM _bak_realtime_tickets WHERE (owner_id IN (SELECT owner_id FROM accounts)) AND device_id IN (SELECT device_id FROM device_sessions);
DROP TABLE _bak_realtime_tickets;
