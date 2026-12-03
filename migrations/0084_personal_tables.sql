-- Personal tags and pins become real rows instead of one JSON document.
-- Order inside this one migration (it runs as a single transaction, so any
-- failure leaves the database exactly as it was): create the tag table, copy
-- tags and pins out of the document, then rebuild personal_organization
-- without the document column.
-- Pins and tag memberships already live as per-field rows in
-- workspace_metadata_winners (foreign keys to accounts and entries, ON DELETE
-- CASCADE). This adds the missing piece, the tag definitions, and copies the
-- old document's data across.
CREATE TABLE IF NOT EXISTS personal_tags (
  viewer_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
  tag_id TEXT NOT NULL,
  label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 400),
  PRIMARY KEY(viewer_id, tag_id)
);
-- Deleting a tag removes everyone's membership rows for it, so no memberships
-- are left pointing at a tag that no longer exists.
CREATE TRIGGER personal_tags_delete AFTER DELETE ON personal_tags BEGIN
  DELETE FROM workspace_metadata_winners WHERE owner_id=OLD.viewer_id AND field='tag/'||OLD.tag_id;
END;
-- Copy tag definitions out of each document.
INSERT OR IGNORE INTO personal_tags(viewer_id,tag_id,label)
SELECT o.viewer_id, t.value->>'$.id', t.value->>'$.label'
FROM personal_organization o, json_each(o.document,'$.tags') t
WHERE json_valid(o.document) AND EXISTS(SELECT 1 FROM accounts a WHERE a.owner_id=o.viewer_id)
  AND t.value->>'$.id' IS NOT NULL AND length(t.value->>'$.label') BETWEEN 1 AND 400;
-- Copy pins into per-field rows. A row that already exists (possibly newer)
-- is never overwritten. Entries that no longer exist are skipped.
INSERT OR IGNORE INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at)
SELECT o.viewer_id, e.value->>'$.entryId', 'pinned', CASE WHEN e.value->>'$.pinned' IN (1,'1','true') THEN 'true' ELSE 'false' END, o.updated_at, 'migration', 'migration-0084', o.updated_at
FROM personal_organization o, json_each(o.document,'$.entries') e
WHERE json_valid(o.document) AND EXISTS(SELECT 1 FROM entries en WHERE en.entry_id=e.value->>'$.entryId');
-- Copy tag memberships. Only for tags that exist and entries that exist.
INSERT OR IGNORE INTO workspace_metadata_winners(owner_id,entry_id,field,value,edited_at,device,operation,recorded_at)
SELECT o.viewer_id, e.value->>'$.entryId', 'tag/'||g.value, 'true', o.updated_at, 'migration', 'migration-0084', o.updated_at
FROM personal_organization o, json_each(o.document,'$.entries') e, json_each(e.value,'$.tagIds') g
WHERE json_valid(o.document)
  AND EXISTS(SELECT 1 FROM entries en WHERE en.entry_id=e.value->>'$.entryId')
  AND EXISTS(SELECT 1 FROM personal_tags pt WHERE pt.viewer_id=o.viewer_id AND pt.tag_id=g.value);
-- Rebuild personal_organization without the document column. It keeps only the
-- revision (compare-and-swap counter), the last operation marker and the time.
-- No other table points at it, so the swap is safe.
CREATE TABLE personal_organization_keep AS SELECT viewer_id,revision,updated_at,operation FROM personal_organization;
DROP TABLE personal_organization;
CREATE TABLE personal_organization (
  viewer_id TEXT PRIMARY KEY REFERENCES accounts(owner_id) ON DELETE CASCADE,
  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
  updated_at INTEGER NOT NULL CHECK(updated_at >= 0),
  operation TEXT
);
INSERT INTO personal_organization(viewer_id,revision,updated_at,operation)
SELECT viewer_id,revision,updated_at,operation FROM personal_organization_keep;
DROP TABLE personal_organization_keep;
-- Other open devices learn about a change through the realtime outbox: on a new
-- row and now on every revision change (it used to fire on a document change).
CREATE TRIGGER realtime_org_insert AFTER INSERT ON personal_organization BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.viewer_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.viewer_id);
END;
CREATE TRIGGER realtime_org_revision AFTER UPDATE OF revision ON personal_organization BEGIN
  INSERT INTO realtime_outbox(kind,account_id,created_at)
  SELECT 'account', NEW.viewer_id, CAST(strftime('%s','now') AS INTEGER)*1000
  WHERE NOT EXISTS (SELECT 1 FROM realtime_outbox WHERE claimed_at IS NULL AND cursor IS NULL AND kind='account' AND account_id=NEW.viewer_id);
END;
