-- Audit #198 finding 2: a viewer's extra websites for an entry were a JSON list in one
-- text column, and entry_id had no foreign key (a trigger did the cleanup by hand).
-- Now one row per domain in entry_domain_values, owned by a real association row, and the
-- association is tied to its entry and viewer by foreign keys with cascade. The hand-made
-- trigger goes away. A row whose list is not valid JSON, or whose entry or viewer is gone,
-- was already invisible to every reader and is not copied. No other table references these.

CREATE TABLE _bak_entry_domain_associations AS SELECT * FROM entry_domain_associations;
DROP TRIGGER entry_domains_delete;
DROP TABLE entry_domain_associations;

CREATE TABLE entry_domain_associations (
 viewer_id TEXT NOT NULL REFERENCES accounts(owner_id) ON DELETE CASCADE,
 entry_id TEXT NOT NULL REFERENCES entries(entry_id) ON DELETE CASCADE,
 PRIMARY KEY(viewer_id,entry_id)
);
CREATE TABLE entry_domain_values (
 viewer_id TEXT NOT NULL,
 entry_id TEXT NOT NULL,
 domain TEXT NOT NULL CHECK(length(domain) BETWEEN 3 AND 253),
 PRIMARY KEY(viewer_id,entry_id,domain),
 FOREIGN KEY(viewer_id,entry_id) REFERENCES entry_domain_associations(viewer_id,entry_id) ON DELETE CASCADE
) WITHOUT ROWID;

INSERT INTO entry_domain_associations(viewer_id,entry_id)
 SELECT b.viewer_id,b.entry_id FROM _bak_entry_domain_associations b
 WHERE b.viewer_id IN (SELECT owner_id FROM accounts) AND b.entry_id IN (SELECT entry_id FROM entries)
  AND json_valid(b.domains_json) AND json_type(b.domains_json)='array';
INSERT OR IGNORE INTO entry_domain_values(viewer_id,entry_id,domain)
 SELECT b.viewer_id,b.entry_id,j.value FROM _bak_entry_domain_associations b, json_each(b.domains_json) j
 WHERE j.type='text' AND length(j.value) BETWEEN 3 AND 253
  AND EXISTS(SELECT 1 FROM entry_domain_associations a WHERE a.viewer_id=b.viewer_id AND a.entry_id=b.entry_id)
  AND json_valid(b.domains_json) AND json_type(b.domains_json)='array';
DROP TABLE _bak_entry_domain_associations;
