-- Email addresses are opaque (#218): the mailbox key is the lowercased address. Gmail dot and plus aliases are
-- different addresses. No account is merged or rewritten.
-- Fails (and applies nothing) if two accounts would end up with the same key.
DROP TABLE IF EXISTS m0082_collision_check;
CREATE TABLE m0082_collision_check(ok INTEGER NOT NULL CHECK (ok = 0));
INSERT INTO m0082_collision_check SELECT count(*) - count(DISTINCT lower(email)) FROM account_emails;
DROP TABLE m0082_collision_check;
DROP TRIGGER account_mailbox_insert;
DROP TRIGGER account_mailbox_update;
-- Unaccepted invites bound to a Gmail-style address were keyed by the old alias-collapsed key. Revoke them; the
-- owner can share again. Invites for other domains already hold the lowercased address and stay valid.
UPDATE access_invites SET revoked_at = CAST(strftime('%s','now') AS INTEGER) * 1000
 WHERE recipient_email IS NOT NULL AND accepted_at IS NULL AND revoked_at IS NULL
   AND substr(recipient_email, instr(recipient_email, '@') + 1) IN ('gmail.com','googlemail.com');
DELETE FROM account_mailbox_keys;
INSERT INTO account_mailbox_keys SELECT owner_id, lower(email) FROM account_emails;
CREATE TRIGGER account_mailbox_insert AFTER INSERT ON account_emails BEGIN
 INSERT INTO account_mailbox_keys SELECT NEW.owner_id, lower(NEW.email);
 SELECT RAISE(ABORT,'mailbox already assigned') WHERE EXISTS(SELECT 1 FROM account_mailbox_keys a JOIN account_mailbox_keys b ON a.mailbox_key=b.mailbox_key WHERE a.owner_id=NEW.owner_id AND b.owner_id<>NEW.owner_id);
END;
CREATE TRIGGER account_mailbox_update AFTER UPDATE OF email ON account_emails BEGIN
 UPDATE account_mailbox_keys SET mailbox_key=lower(NEW.email) WHERE owner_id=NEW.owner_id;
 SELECT RAISE(ABORT,'mailbox already assigned') WHERE EXISTS(SELECT 1 FROM account_mailbox_keys a JOIN account_mailbox_keys b ON a.mailbox_key=b.mailbox_key WHERE a.owner_id=NEW.owner_id AND b.owner_id<>NEW.owner_id);
END;
