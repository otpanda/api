-- Owner decision, 2026-11-30: both settings may coexist. Extra verification
-- protects normal sign-in; email-only recovery remains a seven-day escape hatch.
-- Drop only the exclusion guards. Preserve all settings and recovery safeguards.
DROP TRIGGER IF EXISTS email_recovery_optin_exclusive;
DROP TRIGGER IF EXISTS new_device_verification_exclusive;
