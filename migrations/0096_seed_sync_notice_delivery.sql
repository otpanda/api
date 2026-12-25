-- Do not send notices left by versions that did not deliver them. The new
-- enrollment writer explicitly opts its notice into delivery in the same
-- transaction as enrollment. Historical rows stay available as evidence.
ALTER TABLE seed_sync_notices ADD COLUMN delivery_ready INTEGER NOT NULL DEFAULT 0 CHECK (delivery_ready IN (0,1));
CREATE INDEX IF NOT EXISTS seed_sync_notices_ready_due ON seed_sync_notices(next_attempt_at,created_at,notice_id) WHERE delivery_ready=1 AND delivered_at IS NULL AND failed_at IS NULL;
CREATE INDEX IF NOT EXISTS seed_sync_notices_ready_health ON seed_sync_notices(created_at) WHERE delivery_ready=1 AND delivered_at IS NULL;
CREATE INDEX IF NOT EXISTS seed_sync_notices_delivered ON seed_sync_notices(delivered_at,notice_id) WHERE delivered_at IS NOT NULL;
