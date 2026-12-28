-- Per-area versions (app#725). The client holds one version per area it fetches
-- separately, sends them on resume or reconnect, and refetches only the areas whose
-- version moved. One row per account and area, bumped by triggers inside the same
-- transaction as the change, so a version exists if and only if the change
-- committed.
--
-- Areas are the reads the app makes separately: entries (the entry set and its
-- display fields), organization (pins, tags and the per-field winners), sources,
-- and account (the shell's account fields). Codes and unassigned are deliberately
-- not versioned: they turn over every few seconds, so a version for them would
-- report "changed" on every check.
--
-- Correctness rule: every trigger bumps EVERY viewer whose view of that area
-- changes. For entries that is the owner and every current reader of the entry,
-- which is the same set the entry reads themselves use (entry_readers: active
-- shares plus live grants, minus the reader's own exclusions). A missed bump
-- leaves a device falsely current, which is worse than a false "changed": a
-- false "changed" costs one read, a missed bump leaves stale data with no way to
-- notice.
--
-- Every bump is skipped for an account that no longer exists. Deleting an account
-- cascades into these tables, and SQLite has already removed the account row when
-- the cascaded delete triggers run, so a row for it would fail the foreign key
-- (and no client is left to read it).
--
-- A missing row reads as version 0, and the route answers "changed" for an area
-- the client has no version for, so no seeding is needed.
CREATE TABLE IF NOT EXISTS area_versions (
  account_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  area TEXT NOT NULL CHECK (area IN ('entries','organization','sources','account')),
  version INTEGER NOT NULL CHECK (version >= 1),
  updated_at INTEGER NOT NULL CHECK (updated_at >= 0),
  PRIMARY KEY (account_id, area)
);


-- The entry set and its display fields.

CREATE TRIGGER area_entry_insert AFTER INSERT ON entries BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v UNION SELECT recipient_id FROM entry_readers WHERE entry_id=NEW.entry_id AND revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_entry_update AFTER UPDATE OF label,account_name,service_id,catalog_id,issuer,created_at ON entries BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v UNION SELECT recipient_id FROM entry_readers WHERE entry_id=NEW.entry_id AND revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
-- Before the delete: the cascade removes the shares, and the readers of the
-- entry are exactly the accounts whose list loses it.

CREATE TRIGGER area_entry_delete BEFORE DELETE ON entries BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v UNION SELECT recipient_id FROM entry_readers WHERE entry_id=OLD.entry_id AND revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- The TOTP flag and digits an entry row shows come from its seed.

CREATE TRIGGER area_seed_insert AFTER INSERT ON totp_seeds BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v UNION SELECT recipient_id FROM entry_readers WHERE entry_id=NEW.entry_id AND revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_seed_update AFTER UPDATE ON totp_seeds BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v UNION SELECT recipient_id FROM entry_readers WHERE entry_id=NEW.entry_id AND revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_seed_delete AFTER DELETE ON totp_seeds BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v UNION SELECT recipient_id FROM entry_readers WHERE entry_id=OLD.entry_id AND revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- The service name and icon every entry of that service displays.

CREATE TRIGGER area_service_update AFTER UPDATE OF name,icon_key,website_host ON services BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT e.owner_id AS v FROM entries e WHERE e.service_id=NEW.service_id UNION SELECT r.recipient_id AS v FROM entries e JOIN entry_readers r ON r.entry_id=e.entry_id WHERE e.service_id=NEW.service_id AND r.revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- A share changes who sees the entry: the recipient gains or loses it, and the
-- owner's sharing state moves with it.

CREATE TRIGGER area_share_insert AFTER INSERT ON entry_shares BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.recipient_id AS v UNION SELECT owner_id FROM entries WHERE entry_id=NEW.entry_id) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_share_update AFTER UPDATE OF revoked_at,allow_automation ON entry_shares BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.recipient_id AS v UNION SELECT owner_id FROM entries WHERE entry_id=NEW.entry_id) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_share_delete AFTER DELETE ON entry_shares BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.recipient_id AS v UNION SELECT owner_id FROM entries WHERE entry_id=OLD.entry_id) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- A recipient's own rejection of one shared entry, and the generation that
-- binds their incarnation of it.

CREATE TRIGGER area_exclusion_insert AFTER INSERT ON recipient_entry_exclusions BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.recipient_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_exclusion_delete AFTER DELETE ON recipient_entry_exclusions BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.recipient_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_generation_insert AFTER INSERT ON recipient_access_generations BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.recipient_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_generation_update AFTER UPDATE ON recipient_access_generations BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.recipient_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- Delegated grants are part of entry_readers, so a grant change moves the
-- grantee's entry set too.

CREATE TRIGGER area_grant_insert AFTER INSERT ON access_grants BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.grantee_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_grant_update AFTER UPDATE OF revoked_at,mode,granted_at ON access_grants BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.grantee_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_grant_delete AFTER DELETE ON access_grants BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.grantee_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_grant_entry_insert AFTER INSERT ON access_grant_entries BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT g.grantee_id AS v FROM access_grants g WHERE g.grant_id=NEW.grant_id) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_grant_entry_delete AFTER DELETE ON access_grant_entries BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT g.grantee_id AS v FROM access_grants g WHERE g.grant_id=OLD.grant_id) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- Per-viewer organization: the document, the tag definitions, and the
-- per-field winners (pins, tag memberships, viewer labels).

CREATE TRIGGER area_organization_insert AFTER INSERT ON personal_organization BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.viewer_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_organization_update AFTER UPDATE ON personal_organization BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.viewer_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_organization_delete AFTER DELETE ON personal_organization BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.viewer_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_tags_insert AFTER INSERT ON personal_tags BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.viewer_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_tags_update AFTER UPDATE ON personal_tags BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.viewer_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_tags_delete AFTER DELETE ON personal_tags BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.viewer_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_winners_insert AFTER INSERT ON workspace_metadata_winners BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_winners_update AFTER UPDATE ON workspace_metadata_winners BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_winners_delete AFTER DELETE ON workspace_metadata_winners BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'organization',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- Sources, and the account fields the shell shows.

CREATE TRIGGER area_source_insert AFTER INSERT ON sources BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'sources',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_source_update AFTER UPDATE ON sources BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'sources',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_source_delete AFTER DELETE ON sources BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'sources',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_update AFTER UPDATE ON accounts BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- A service row is never deleted today (no route removes one); the trigger is here
-- so that a future delete cannot leave every entry showing a stale name or icon.
CREATE TRIGGER area_service_delete AFTER DELETE ON services BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'entries',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT e.owner_id AS v FROM entries e WHERE e.service_id=OLD.service_id UNION SELECT r.recipient_id AS v FROM entries e JOIN entry_readers r ON r.entry_id=e.entry_id WHERE e.service_id=OLD.service_id AND r.revoked_at IS NULL) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;

-- The account area is what /v1/manage/account shows: the email, the passkey count,
-- the Google link and its picture/name, and the recovery devices. Those live in
-- four tables of their own, so the accounts row alone would go stale forever after
-- a passkey add or revoke, a Google link or unlink, a recovery device add or
-- revoke, or an email change.
--
-- The update triggers name only the columns that read uses. A sign-in writes the
-- passkey counter and last_used_at, and a device key its last_used_at, on every
-- login; bumping on those would make every device refetch the account area each
-- time someone signs in. If the account read ever shows another column of these
-- tables, add it here.
CREATE TRIGGER area_account_account_emails_insert AFTER INSERT ON account_emails BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_account_emails_update AFTER UPDATE OF email ON account_emails BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_account_emails_delete AFTER DELETE ON account_emails BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_passkey_credentials_insert AFTER INSERT ON passkey_credentials BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_passkey_credentials_update AFTER UPDATE OF revoked_at ON passkey_credentials BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_passkey_credentials_delete AFTER DELETE ON passkey_credentials BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_provider_identities_insert AFTER INSERT ON provider_identities BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_provider_identities_update AFTER UPDATE OF revoked_at,picture,display_name ON provider_identities BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_provider_identities_delete AFTER DELETE ON provider_identities BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_durable_device_keys_insert AFTER INSERT ON durable_device_keys BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_durable_device_keys_update AFTER UPDATE OF revoked_at ON durable_device_keys BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT NEW.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
CREATE TRIGGER area_account_durable_device_keys_delete AFTER DELETE ON durable_device_keys BEGIN
  INSERT INTO area_versions(account_id,area,version,updated_at)
  SELECT c.v,'account',1,CAST(strftime('%s','now') AS INTEGER)*1000 FROM (SELECT OLD.owner_id AS v) c
  WHERE EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=c.v)
  ON CONFLICT(account_id,area) DO UPDATE SET version=version+1,updated_at=excluded.updated_at;
END;
