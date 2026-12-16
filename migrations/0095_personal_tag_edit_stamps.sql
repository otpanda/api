-- Definitions stay in their canonical per-viewer table. Track only edit stamps
-- here, and keep deletion markers separately after the definition is removed.
ALTER TABLE personal_tags ADD COLUMN edited_at INTEGER NOT NULL DEFAULT 0 CHECK(edited_at >= 0);
ALTER TABLE personal_tags ADD COLUMN edit_device TEXT NOT NULL DEFAULT 'server';
ALTER TABLE personal_tags ADD COLUMN edit_operation TEXT NOT NULL DEFAULT 'pre_sync';
UPDATE personal_tags SET edited_at=COALESCE((SELECT updated_at FROM personal_organization po WHERE po.viewer_id=personal_tags.viewer_id),0);
CREATE TABLE personal_tag_tombstones (
 viewer_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 tag_id TEXT NOT NULL,
 edited_at INTEGER NOT NULL CHECK(edited_at >= 0),
 edit_device TEXT NOT NULL,
 edit_operation TEXT NOT NULL,
 PRIMARY KEY(viewer_id,tag_id)
);
