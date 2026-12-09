-- The optional self-declared platform report rides the browser signup ceremony into the login handoff (Refs otpanda/app#477).
-- Display only, never authority. NULL for older clients; the native Android signup reports its platform at /auth/native/signup/finish instead.
ALTER TABLE web_signup_starts ADD COLUMN platform TEXT;
