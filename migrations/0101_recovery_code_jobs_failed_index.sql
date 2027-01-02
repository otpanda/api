-- api#183: the code-job readiness questions are now separate statements because SQLite will not use a
-- partial index through the OR that used to join them. This is the index for the failed one; the expiry
-- question is already served by recovery_code_jobs_expiry.
CREATE INDEX IF NOT EXISTS recovery_code_jobs_failed
  ON recovery_code_jobs(failed_at) WHERE failed_at IS NOT NULL;
