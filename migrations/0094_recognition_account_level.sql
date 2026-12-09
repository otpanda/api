-- Account-level device recognition. Recognition was bound to the exact Google
-- identity by the first implementation, so passkey and other sign-in methods
-- never remembered the device. provider_identity_id is now nullable:
-- NULL means the recognition is account-level. The guard accepts an owner
-- match with NULL or with the matching identity, so existing identity-bound
-- rows keep working. Revocation (recovery, identity revocation, generation
-- change) is unchanged.
CREATE TABLE recognized_browsers_new (
 recognition_id TEXT PRIMARY KEY,
 secret_digest TEXT NOT NULL CHECK(length(secret_digest)=64),
 owner_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 provider_identity_id TEXT REFERENCES provider_identities(identity_id) ON DELETE CASCADE,
 generation INTEGER NOT NULL,
 created_at INTEGER NOT NULL,
 revoked_at INTEGER
);
INSERT INTO recognized_browsers_new (recognition_id,secret_digest,owner_id,provider_identity_id,generation,created_at,revoked_at)
 SELECT recognition_id,secret_digest,owner_id,provider_identity_id,generation,created_at,revoked_at FROM recognized_browsers;
DROP TABLE recognized_browsers;
-- legacy_alter_table skips the schema-wide trigger re-validation a rename
-- otherwise forces: nothing references recognized_browsers, and out-of-order
-- harness application (0063 applied late) leaves 0083's google-profile trigger
-- temporarily unvalidatable.
PRAGMA legacy_alter_table=ON;
ALTER TABLE recognized_browsers_new RENAME TO recognized_browsers;
PRAGMA legacy_alter_table=OFF;
CREATE INDEX recognized_browsers_owner ON recognized_browsers(owner_id);
