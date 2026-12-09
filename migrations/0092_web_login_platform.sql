-- The optional self-declared platform report rides the browser login ceremony from start to completion (Refs otpanda/app#477).
-- Display only, never authority. NULL for older clients and for the signup paths that share these tables.
ALTER TABLE web_login_starts ADD COLUMN platform TEXT;
ALTER TABLE web_login_handoffs ADD COLUMN platform TEXT;
