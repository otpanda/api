import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
const FILE='0092_web_login_platform.sql';
test('0092 adds a nullable platform column to the browser login tables, existing rows stay NULL',()=>{
 const db=database(':memory:',{skip:[FILE]});
 db.sqlite.prepare("INSERT INTO web_login_starts (ceremony_id,secret_digest,cookie_digest,challenge,state,created_at,expires_at) VALUES ('c','s','k','ch','st',1,2)").run();
 db.migrate(FILE);
 assert.equal(db.sqlite.prepare('SELECT platform FROM web_login_starts').get().platform,null);
 db.sqlite.prepare("INSERT INTO web_login_starts (ceremony_id,secret_digest,cookie_digest,challenge,state,created_at,expires_at,platform) VALUES ('c2','s','k','ch','st',1,2,'{}')").run();
 db.sqlite.prepare("INSERT INTO accounts VALUES ('u1',1)").run();
 db.sqlite.prepare("INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES('cr','u1','pk',0,'[]','singleDevice',0,1)").run();
 db.sqlite.prepare("INSERT INTO web_login_handoffs (handoff_id,secret_digest,binding_digest,owner_id,credential_id,generation,verified_at,challenge,state,created_at,expires_at,platform) VALUES ('h','s','b','u1','cr',1,1,'ch','st',1,2,'{}')").run();
 db.sqlite.close();
});
