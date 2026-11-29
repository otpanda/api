-- One-use tickets for the requester wait socket of a pending new-device login.
-- Same shape as phone_signin_wait_tickets: only a digest is stored, the ticket
-- redeems exactly once at the upgrade, and the socket closes at close_at.
-- The socket carries no data; it only says "changed" so the requester re-reads
-- its own authenticated status.
CREATE TABLE protection_wait_tickets (
  ticket_id TEXT PRIMARY KEY,
  secret_digest TEXT NOT NULL CHECK (length(secret_digest) = 64),
  pending_id TEXT NOT NULL REFERENCES pending_logins(pending_id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
  close_at INTEGER NOT NULL CHECK (close_at > created_at)
);
CREATE INDEX protection_wait_tickets_pending ON protection_wait_tickets(pending_id, expires_at);
