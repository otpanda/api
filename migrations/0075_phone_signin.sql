-- Phone-approved sign-in delegation (inactive until mounted). A request is
-- state-only: the correct number is generated at attach, digest-compared at
-- decide and sealed for the request-key holder's channel only; the granted
-- session proves its method through
-- phone_signin_delegations. device_sessions gains the delegated method arm:
-- exactly one of passkey credential, provider identity or delegation proves a
-- session (same rebuild precedent as 0071: children copied aside, parent
-- rebuilt, everything restored; native_exchanges is untouched).
CREATE TABLE phone_signin_requests (
  request_id TEXT PRIMARY KEY,
  number_digest TEXT CHECK (number_digest IS NULL OR length(number_digest) = 64),
  sealed_number TEXT,
  sealed_choices TEXT,
  request_key_jwk TEXT NOT NULL,
  pkce_challenge TEXT NOT NULL CHECK (length(pkce_challenge) = 43),
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied')),
 rendezvous_digest TEXT,bound_owner_id TEXT,bound_device_id TEXT,bound_at INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approver_device_id TEXT,
  decided_at INTEGER,
  claim_nonce TEXT,
  claimed_at INTEGER,
  sealed_grant TEXT,
  CHECK ((claimed_at IS NULL) = (claim_nonce IS NULL)),
  CHECK ((number_digest IS NULL) = (sealed_number IS NULL))
);
CREATE INDEX phone_signin_requests_expiry ON phone_signin_requests(expires_at);

CREATE TABLE phone_signin_delegations (
  delegation_id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL,
  approving_kind TEXT NOT NULL CHECK (approving_kind IN ('passkey','device-key')),
  approving_credential_id TEXT,
  approving_key_id TEXT,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  CHECK ((approving_kind='passkey') = (approving_credential_id IS NOT NULL)),
  CHECK ((approving_kind='device-key') = (approving_key_id IS NOT NULL))
);
CREATE INDEX phone_signin_delegations_owner ON phone_signin_delegations(owner_id,revoked_at);

CREATE TABLE _bak_device_access_handles AS SELECT * FROM device_access_handles;
CREATE TABLE _bak_access_lineages AS SELECT * FROM access_lineages;
CREATE TABLE _bak_assignment_intents AS SELECT * FROM assignment_intents;
CREATE TABLE _bak_assignment_receipts AS SELECT * FROM assignment_receipts;
CREATE TABLE _bak_browser_exchanges AS SELECT * FROM browser_exchanges;
CREATE TABLE _bak_device_refresh_handles AS SELECT * FROM device_refresh_handles;
CREATE TABLE _bak_device_session_info AS SELECT * FROM device_session_info;
CREATE TABLE _bak_enrolled_approvals AS SELECT * FROM enrolled_approvals;
CREATE TABLE _bak_google_enrollment_grants AS SELECT * FROM google_enrollment_grants;
CREATE TABLE _bak_native_challenges AS SELECT * FROM native_challenges;
CREATE TABLE _bak_native_keys AS SELECT * FROM native_keys;
CREATE TABLE _bak_passkey_add_authorizations AS SELECT * FROM passkey_add_authorizations;
CREATE TABLE _bak_realtime_tickets AS SELECT * FROM realtime_tickets;
CREATE TABLE _bak_rule_intents AS SELECT * FROM rule_intents;
CREATE TABLE _bak_device_sessions AS SELECT * FROM device_sessions;

DROP TABLE device_access_handles;
DROP TABLE access_lineages;
DROP TABLE assignment_receipts;
DROP TABLE assignment_intents;
DROP TABLE browser_exchanges;
DROP TABLE device_refresh_handles;
DROP TABLE device_session_info;
DROP TABLE enrolled_approvals;
DROP TABLE google_enrollment_grants;
DROP TABLE native_challenges;
DROP TABLE native_keys;
DROP TABLE passkey_add_authorizations;
DROP TABLE realtime_tickets;
DROP TABLE rule_intents;
DROP TABLE device_sessions;

CREATE TABLE device_sessions (
  device_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  credential_id TEXT REFERENCES passkey_credentials(credential_id) ON DELETE CASCADE,
  provider_identity_id TEXT REFERENCES provider_identities(identity_id) ON DELETE CASCADE,
  delegation_id TEXT REFERENCES phone_signin_delegations(delegation_id),
  generation INTEGER NOT NULL,
  client_kind TEXT NOT NULL CHECK (client_kind IN ('web', 'android', 'extension', 'desktop')),
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  browser_binding_digest TEXT,
  CHECK ((credential_id IS NOT NULL) + (provider_identity_id IS NOT NULL) + (delegation_id IS NOT NULL) = 1)
);
CREATE INDEX device_sessions_owner ON device_sessions(owner_id);
CREATE INDEX device_sessions_binding ON device_sessions(browser_binding_digest);

CREATE TABLE access_lineages (
 lineage_id TEXT PRIMARY KEY,
 device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 public_key TEXT NOT NULL CHECK(length(public_key)=87),
 created_at INTEGER NOT NULL
, head_handle_id TEXT, last_renewed_at INTEGER);
CREATE INDEX access_lineages_device ON access_lineages(device_id,created_at);

CREATE TABLE assignment_intents (
 intent_id TEXT PRIMARY KEY,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 generation INTEGER NOT NULL,
 source_id TEXT NOT NULL,
 event_id TEXT NOT NULL,
 entry_id TEXT NOT NULL,
 entry_revision INTEGER NOT NULL,
 envelope TEXT NOT NULL CHECK(json_valid(envelope)),
 received_at INTEGER NOT NULL,
 code_expires_at INTEGER NOT NULL,
 action_digest TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 consumed_at INTEGER,
 result_expires_at INTEGER NOT NULL,
 retired_at INTEGER
, rule_json TEXT, rule_result TEXT CHECK (rule_result IS NULL OR rule_result IN ('saved','exists','paused','unavailable')));
CREATE INDEX assignment_intents_owner ON assignment_intents(owner_id,expires_at);
CREATE INDEX assignment_intents_cleanup ON assignment_intents(result_expires_at);
CREATE TABLE assignment_receipts (
 intent_id TEXT PRIMARY KEY REFERENCES assignment_intents(intent_id) ON DELETE CASCADE,
 assignment_changes INTEGER NOT NULL CHECK(assignment_changes=1)
);

CREATE TABLE browser_exchanges (
  exchange_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
  device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  challenge TEXT NOT NULL CHECK(length(challenge)=43),
  redirect_uri TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX browser_exchanges_device_expiry ON browser_exchanges(device_id,expires_at);
CREATE INDEX browser_exchanges_expiry ON browser_exchanges(expires_at);

CREATE TABLE device_access_handles (
  handle_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
  device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
, lineage_id TEXT REFERENCES access_lineages(lineage_id) ON DELETE CASCADE, renewed_at INTEGER, renew_receipt TEXT);
CREATE INDEX device_access_device_expiry ON device_access_handles(device_id,expires_at);
CREATE INDEX device_access_expiry ON device_access_handles(expires_at);
CREATE INDEX device_access_lineage ON device_access_handles(lineage_id) WHERE lineage_id IS NOT NULL;

CREATE TABLE device_refresh_handles (
  handle_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
  device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX device_handles_device ON device_refresh_handles(device_id);

CREATE TABLE device_session_info (
 device_id TEXT PRIMARY KEY REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 browser TEXT CHECK (browser IS NULL OR browser IN ('chrome','edge','firefox','safari','opera','samsung','other')),
 os TEXT CHECK (os IS NULL OR os IN ('android','windows','mac','ios','linux','chromeos','other')),
 name TEXT CHECK (name IS NULL OR length(name) BETWEEN 1 AND 60)
) WITHOUT ROWID;
CREATE INDEX device_session_info_owner ON device_session_info(owner_id);

CREATE TABLE enrolled_approvals(
 change_id TEXT PRIMARY KEY,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 generation INTEGER NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN('passkey-add','device-key-add')),
 target TEXT,
 target_jwk TEXT,
 requester_device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 requester_label TEXT CHECK(requester_label IS NULL OR length(requester_label)<=64),
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at AND expires_at-created_at<=600000),
 approved_at INTEGER,
 approver_device_id TEXT,
 approver_key_id TEXT,
 consumed_at INTEGER,
 consume_receipt TEXT,
 CHECK((approved_at IS NULL)=(approver_device_id IS NULL)),
 CHECK((approved_at IS NULL)=(approver_key_id IS NULL)),
 CHECK((consumed_at IS NULL)=(consume_receipt IS NULL)),
 CHECK((kind='device-key-add')=(target IS NOT NULL AND target_jwk IS NOT NULL))
);
CREATE UNIQUE INDEX enrolled_approvals_open ON enrolled_approvals(owner_id,requester_device_id,kind) WHERE consumed_at IS NULL;
CREATE INDEX enrolled_approvals_expiry ON enrolled_approvals(expires_at);

CREATE TABLE google_enrollment_grants (
 grant_id TEXT PRIMARY KEY, secret_digest TEXT NOT NULL,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 generation INTEGER NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL,
 created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL
, consumed_at INTEGER);
CREATE INDEX google_enrollment_expiry ON google_enrollment_grants(expires_at);

CREATE TABLE native_challenges (
 challenge_id TEXT PRIMARY KEY,
 secret_digest TEXT NOT NULL CHECK(length(secret_digest)=64),
 device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 purpose TEXT NOT NULL CHECK(purpose IN ('renew','logout')),
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 used_at INTEGER,
 receipt TEXT
);
CREATE INDEX native_challenges_device ON native_challenges(device_id,expires_at);

CREATE TABLE native_keys (
 device_id TEXT PRIMARY KEY REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 public_key TEXT NOT NULL CHECK(length(public_key)=87),
 created_at INTEGER NOT NULL
);

CREATE TABLE "passkey_add_authorizations"(
 auth_id TEXT PRIMARY KEY,
 secret_digest TEXT NOT NULL CHECK(length(secret_digest)=64),
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 generation INTEGER NOT NULL,
 approver_credential_id TEXT,
 approver_key_id TEXT,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL CHECK(expires_at>created_at AND expires_at-created_at<=120000),
 CHECK((approver_credential_id IS NULL)<>(approver_key_id IS NULL))
);
CREATE UNIQUE INDEX passkey_add_authorizations_device ON passkey_add_authorizations(owner_id,device_id);
CREATE INDEX passkey_add_authorizations_expiry ON passkey_add_authorizations(expires_at);

CREATE TABLE realtime_tickets (
  ticket_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
  owner_id TEXT NOT NULL,
  device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
  generation INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
  close_at INTEGER NOT NULL CHECK (close_at > created_at)
);
CREATE INDEX realtime_tickets_device ON realtime_tickets(device_id, expires_at);
CREATE INDEX realtime_tickets_expiry ON realtime_tickets(expires_at);

CREATE TABLE phone_signin_wait_tickets (
  ticket_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
  request_id TEXT NOT NULL REFERENCES phone_signin_requests(request_id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
  close_at INTEGER NOT NULL CHECK (close_at > created_at)
);
CREATE INDEX phone_signin_wait_tickets_request ON phone_signin_wait_tickets(request_id, expires_at);
CREATE INDEX phone_signin_wait_tickets_expiry ON phone_signin_wait_tickets(expires_at);

CREATE TABLE rule_intents (
 intent_id TEXT PRIMARY KEY,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES device_sessions(device_id) ON DELETE CASCADE,
 generation INTEGER NOT NULL,
 operation TEXT NOT NULL CHECK(operation IN ('review','edit','resume')),
 subject_id TEXT NOT NULL,
 source_id TEXT,
 entry_id TEXT NOT NULL,
 entry_revision INTEGER NOT NULL,
 subject_json TEXT NOT NULL CHECK(json_valid(subject_json)),
 action_digest TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 consumed_at INTEGER,
 retired_at INTEGER,
 result_expires_at INTEGER NOT NULL,
 rule_json TEXT,
 rule_result TEXT CHECK(rule_result IS NULL OR rule_result IN ('saved','exists','paused','updated','resumed','unavailable'))
);
CREATE INDEX rule_intents_owner ON rule_intents(owner_id,expires_at);
CREATE INDEX rule_intents_cleanup ON rule_intents(result_expires_at);

INSERT INTO device_sessions (device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at,revoked_at,browser_binding_digest) SELECT device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at,revoked_at,browser_binding_digest FROM _bak_device_sessions;
INSERT INTO access_lineages SELECT * FROM _bak_access_lineages;
INSERT INTO assignment_intents SELECT * FROM _bak_assignment_intents;
INSERT INTO assignment_receipts SELECT * FROM _bak_assignment_receipts;
INSERT INTO browser_exchanges SELECT * FROM _bak_browser_exchanges;
INSERT INTO device_access_handles SELECT * FROM _bak_device_access_handles;
INSERT INTO device_refresh_handles SELECT * FROM _bak_device_refresh_handles;
INSERT INTO device_session_info SELECT * FROM _bak_device_session_info;
INSERT INTO enrolled_approvals SELECT * FROM _bak_enrolled_approvals;
INSERT INTO google_enrollment_grants SELECT * FROM _bak_google_enrollment_grants;
INSERT INTO native_challenges SELECT * FROM _bak_native_challenges;
INSERT INTO native_keys SELECT * FROM _bak_native_keys;
INSERT INTO passkey_add_authorizations SELECT * FROM _bak_passkey_add_authorizations;
INSERT INTO realtime_tickets SELECT * FROM _bak_realtime_tickets;
INSERT INTO rule_intents SELECT * FROM _bak_rule_intents;

CREATE TRIGGER realtime_device_revoke AFTER UPDATE OF revoked_at ON device_sessions WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO realtime_outbox(kind,account_id,device_id,created_at)
  SELECT 'device', NEW.owner_id, NEW.device_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='device' AND account_id=NEW.owner_id AND device_id=NEW.device_id);
END;
CREATE TRIGGER realtime_ticket_activity AFTER INSERT ON realtime_tickets BEGIN
  INSERT INTO realtime_activity(account_id,last_ticket_at) VALUES (NEW.owner_id,NEW.created_at)
  ON CONFLICT(account_id) DO UPDATE SET last_ticket_at=max(last_ticket_at,excluded.last_ticket_at);
END;

DROP TABLE _bak_device_access_handles;
DROP TABLE _bak_access_lineages;
DROP TABLE _bak_assignment_receipts;
DROP TABLE _bak_assignment_intents;
DROP TABLE _bak_browser_exchanges;
DROP TABLE _bak_device_refresh_handles;
DROP TABLE _bak_device_session_info;
DROP TABLE _bak_enrolled_approvals;
DROP TABLE _bak_google_enrollment_grants;
DROP TABLE _bak_native_challenges;
DROP TABLE _bak_native_keys;
DROP TABLE _bak_passkey_add_authorizations;
DROP TABLE _bak_realtime_tickets;
DROP TABLE _bak_rule_intents;
DROP TABLE _bak_device_sessions;
