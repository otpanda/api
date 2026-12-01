-- Content-free realtime hints for direct passkey and Google link changes (issue #57). 0037 only covered device and
-- generation changes, so a passkey added, revoked or renamed, or a Google link added, removed or re-profiled, reached
-- other open clients only through the sessions it happened to retire. Each trigger writes one 'account' hint for the
-- owner, coalesced like 0037: a new hint joins a pending row only while that row is unclaimed and unstarted.
-- Not hinted on purpose: passkey counter/last_used_at/backed_up updates (every sign-in), passkey_metadata aaguid-only
-- writes (display hint set at registration, which already comes with the credential insert).
CREATE TRIGGER realtime_passkey_insert AFTER INSERT ON passkey_credentials BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
CREATE TRIGGER realtime_passkey_revoke AFTER UPDATE OF revoked_at ON passkey_credentials WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
CREATE TRIGGER realtime_passkey_label_insert AFTER INSERT ON passkey_metadata WHEN NEW.label IS NOT NULL BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
CREATE TRIGGER realtime_passkey_label_update AFTER UPDATE OF label ON passkey_metadata WHEN OLD.label IS NOT NEW.label BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
CREATE TRIGGER realtime_google_link_insert AFTER INSERT ON provider_identities BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
CREATE TRIGGER realtime_google_link_revoke AFTER UPDATE OF revoked_at ON provider_identities WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
-- Picture and display name are refreshed on Google sign-in; hint only when they actually changed.
CREATE TRIGGER realtime_google_profile_update AFTER UPDATE OF picture, display_name ON provider_identities WHEN OLD.picture IS NOT NEW.picture OR OLD.display_name IS NOT NEW.display_name BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.owner_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.owner_id);
END;
