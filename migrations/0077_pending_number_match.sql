-- Number matching for the signed-in-client second factor. The requester
-- browser sees match_number (token + browser binding); an eligible approver
-- client sees only match_choices (JSON array of 3 distinct two-digit strings,
-- shuffled) and must pick the right one. Nullable: rows created before this
-- migration have no number and cannot be approved by number.
ALTER TABLE pending_logins ADD COLUMN match_number TEXT CHECK(match_number IS NULL OR match_number GLOB '[1-9][0-9]');
ALTER TABLE pending_logins ADD COLUMN match_choices TEXT CHECK(match_choices IS NULL OR length(match_choices)<=32);
