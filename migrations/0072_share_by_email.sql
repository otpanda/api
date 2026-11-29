-- Typed-email sharing: an invite mailed to a mailbox is bound to it, so only an account
-- holding that mailbox can accept after signup or sign-in (user decision 2026-11-28).
ALTER TABLE access_invites ADD COLUMN recipient_email TEXT;
