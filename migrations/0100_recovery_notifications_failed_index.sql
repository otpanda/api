-- api#183: on a cache miss the public readiness probe asks whether any recovery notification failed, with no
-- index to answer it, so it scanned the table. This partial index holds only failed rows - exactly what the
-- probe looks for - and SQLite answers the probe from it as a covering index, which
-- test/public-recovery-status.test.js pins by explaining the probe's own statement.
CREATE INDEX IF NOT EXISTS recovery_notifications_failed
  ON recovery_notifications(failed_at) WHERE failed_at IS NOT NULL;
