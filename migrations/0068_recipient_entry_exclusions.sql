-- Recipient-owned rejection of one shared account. Filters every human and
-- delegated machine read through the canonical view, not just UI visibility.
CREATE TABLE recipient_entry_exclusions (
 recipient_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 entry_id TEXT NOT NULL REFERENCES entries(entry_id) ON DELETE CASCADE,
 created_at INTEGER NOT NULL,
 PRIMARY KEY(recipient_id,entry_id)
);
DROP VIEW entry_readers;
CREATE VIEW entry_readers AS SELECT readers.* FROM (
  SELECT s.entry_id AS entry_id, s.recipient_id AS recipient_id, s.allow_automation AS allow_automation, s.created_at AS created_at, NULL AS revoked_at
    FROM entry_shares s WHERE s.revoked_at IS NULL
  UNION ALL
  SELECT e.entry_id, g.grantee_id, g.can_delegate, g.granted_at, NULL
    FROM access_grants g JOIN entries e ON e.owner_id = g.owner_id
   WHERE g.revoked_at IS NULL AND (g.mode = 'all'
     OR (g.mode = 'allow' AND EXISTS (SELECT 1 FROM access_grant_entries l WHERE l.grant_id = g.grant_id AND l.entry_id = e.entry_id))
     OR (g.mode = 'deny' AND NOT EXISTS (SELECT 1 FROM access_grant_entries l WHERE l.grant_id = g.grant_id AND l.entry_id = e.entry_id)))) readers WHERE NOT EXISTS(SELECT 1 FROM recipient_entry_exclusions x WHERE x.entry_id=readers.entry_id AND x.recipient_id=readers.recipient_id);

CREATE TRIGGER realtime_recipient_exclusion_insert AFTER INSERT ON recipient_entry_exclusions BEGIN
 INSERT INTO realtime_outbox(kind,account_id,created_at) SELECT 'account',NEW.recipient_id,NEW.created_at
 WHERE NOT EXISTS(SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.recipient_id);
 UPDATE entries SET mutation_revision=mutation_revision+1 WHERE entry_id=NEW.entry_id;
END;
CREATE TRIGGER realtime_recipient_exclusion_delete AFTER DELETE ON recipient_entry_exclusions BEGIN
 INSERT INTO realtime_outbox(kind,account_id,created_at) SELECT 'account',OLD.recipient_id,CAST(strftime('%s','now') AS INTEGER)*1000
 WHERE NOT EXISTS(SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=OLD.recipient_id);
 UPDATE entries SET mutation_revision=mutation_revision+1 WHERE entry_id=OLD.entry_id;
END;
-- Capture canonical grant recipients before cascades remove owner entries.
DROP TRIGGER realtime_entry_delete;
CREATE TRIGGER realtime_entry_delete BEFORE DELETE ON entries BEGIN
 INSERT INTO realtime_outbox(kind,account_id,created_at) SELECT 'account',OLD.owner_id,CAST(strftime('%s','now') AS INTEGER)*1000
 WHERE NOT EXISTS(SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=OLD.owner_id);
 INSERT INTO realtime_outbox(kind,account_id,payload,created_at)
 SELECT 'accounts',OLD.owner_id,json_group_array(r),CAST(strftime('%s','now') AS INTEGER)*1000
 FROM (SELECT r,(row_number() OVER(ORDER BY r)-1)/100 AS g FROM (SELECT DISTINCT recipient_id AS r FROM entry_readers WHERE entry_id=OLD.entry_id AND recipient_id<>OLD.owner_id)) GROUP BY g;
END;
