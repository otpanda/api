-- Audit #198 finding 1: three foreign keys had no ON DELETE action, so deleting the
-- parent row failed instead of removing the dependent row. Both tables below get the
-- cascade that matches their meaning. SQLite cannot change a foreign key in place, so
-- each table is copied aside, dropped, recreated and refilled. No other table
-- references either one.
-- (device_sessions.delegation_id is the third finding-1 key; it is handled separately
-- because fifteen tables reference device_sessions.)

CREATE TABLE _bak_web_login_handoffs AS SELECT * FROM web_login_handoffs;
DROP TABLE web_login_handoffs;
CREATE TABLE web_login_handoffs (
 handoff_id TEXT PRIMARY KEY,
 secret_digest TEXT NOT NULL,
 binding_digest TEXT NOT NULL,
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 credential_id TEXT NOT NULL REFERENCES passkey_credentials(credential_id) ON DELETE CASCADE,
 generation INTEGER NOT NULL,
 verified_at INTEGER NOT NULL,
 challenge TEXT NOT NULL,
 state TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL
);
CREATE INDEX web_login_handoffs_expiry ON web_login_handoffs(expires_at);
INSERT INTO web_login_handoffs SELECT * FROM _bak_web_login_handoffs
 WHERE owner_id IN (SELECT owner_id FROM accounts) AND credential_id IN (SELECT credential_id FROM passkey_credentials);
DROP TABLE _bak_web_login_handoffs;

CREATE TABLE _bak_service_routes AS SELECT * FROM service_routes;
DROP TABLE service_routes;
CREATE TABLE service_routes (
  route_id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  service_id TEXT NOT NULL REFERENCES services(service_id) ON DELETE CASCADE,
  source_id TEXT NOT NULL,
  origin_kind TEXT NOT NULL CHECK (origin_kind IN ('email_address','email_domain','sms_number')),
  origin_value TEXT NOT NULL,
  entry_id TEXT,
  account_hint TEXT, phrase TEXT CHECK (phrase IS NULL OR length(phrase) BETWEEN 1 AND 120), created_at INTEGER, template_fp TEXT CHECK (template_fp IS NULL OR (length(template_fp)=67 AND template_fp LIKE 'v1:%')), saved_template_fp TEXT CHECK (saved_template_fp IS NULL OR (length(saved_template_fp)=67 AND saved_template_fp LIKE 'v1:%')), paused_at INTEGER,
  FOREIGN KEY(owner_id,source_id) REFERENCES sources(owner_id,source_id) ON DELETE CASCADE,
  FOREIGN KEY(owner_id,entry_id) REFERENCES entries(owner_id,entry_id) ON DELETE CASCADE
);
CREATE INDEX routes_source ON service_routes(owner_id,source_id);
CREATE UNIQUE INDEX service_routes_unique ON service_routes(owner_id,service_id,source_id,origin_kind,origin_value,COALESCE(entry_id,''),COALESCE(account_hint,''),COALESCE(phrase,''),COALESCE(template_fp,''));
CREATE TRIGGER realtime_routes_insert AFTER INSERT ON service_routes BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
CREATE TRIGGER realtime_routes_update AFTER UPDATE OF phrase,template_fp ON service_routes BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
CREATE TRIGGER realtime_routes_delete AFTER DELETE ON service_routes BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', OLD.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=OLD.owner_id);
END;
INSERT INTO service_routes (route_id,owner_id,service_id,source_id,origin_kind,origin_value,entry_id,account_hint,phrase,created_at,template_fp,saved_template_fp,paused_at)
 SELECT b.route_id,b.owner_id,b.service_id,b.source_id,b.origin_kind,b.origin_value,b.entry_id,b.account_hint,b.phrase,b.created_at,b.template_fp,b.saved_template_fp,b.paused_at
 FROM _bak_service_routes b WHERE b.service_id IN (SELECT service_id FROM services);
DROP TABLE _bak_service_routes;
