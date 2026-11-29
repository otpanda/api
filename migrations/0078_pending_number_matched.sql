-- Set when a signed-in client approved by picking the right number. The
-- issuance guard accepts a client approval with either the legacy fresh local
-- verification (local_verified_at) or this number match, never a bare session.
ALTER TABLE pending_logins ADD COLUMN number_matched_at INTEGER;
