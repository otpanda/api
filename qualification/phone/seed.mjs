// Generates a synthetic scratch D1 seed with the REAL account/session services and a REAL clock.
// Output: qualification/phone/seed.sql (SQL for the scratch database) and fixture.json (synthetic ids and keys; never uploaded, never reused).
import {readFileSync,writeFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {database} from '../../test/sqlite-helper.js';
import {DeviceSessionService} from '../../src/device-sessions.js';
import {newKey,authenticator} from './authn.mjs';
const OWNER='9e5b7a96-2b2d-4a3e-90a1-a9c6ff69083c',SKIP=/^INSERT OR REPLACE INTO (passkey_credentials|device_sessions|device_refresh_handles|device_access_handles|realtime_outbox)\(/;
const db=database(),now=Date.now();
for(const line of readFileSync(new URL('../seed.sql',import.meta.url),'utf8').split('\n')){
 const l=line.trim();if(!l||l.startsWith('PRAGMA')||SKIP.test(l))continue;
 db.sqlite.exec(l);
}
const privateJwk=newKey(),id=randomBytes(32).toString('base64url'),a=authenticator(privateJwk,id);
db.sqlite.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)').run(id,OWNER,new Uint8Array(a.credential.publicKey),0,'[]','singleDevice',0,now);
const web=await new DeviceSessionService(db).issue({proof:{authMethod:'passkey',credentialId:id,ownerId:OWNER,generation:0,purpose:'authenticate',verifiedAt:now},clientKind:'web'});
if(!web?.access)throw Error('Session seed failed');
const q=s=>"'"+s.replaceAll("'","''")+"'";
const lit=v=>v===null||v===undefined?'NULL':typeof v==='number'||typeof v==='bigint'?String(v):v instanceof Uint8Array?"X'"+Buffer.from(v).toString('hex')+"'":q(String(v));
const out=['PRAGMA defer_foreign_keys=ON;'];
const tables=db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '\\_test%' ESCAPE '\\' AND name NOT LIKE 'd1_%' ORDER BY name").all().map(r=>r.name);
let rows=0;
for(const t of tables){
 const cols=db.sqlite.prepare('PRAGMA table_xinfo('+t+')').all().filter(c=>c.hidden===0).map(c=>c.name);
 for(const r of db.sqlite.prepare('SELECT '+cols.join(',')+' FROM '+t).all()){out.push('INSERT OR REPLACE INTO '+t+'('+cols.join(',')+') VALUES('+cols.map(c=>lit(r[c])).join(',')+');');rows++;}
}
writeFileSync(new URL('./seed.sql',import.meta.url),out.join('\n')+'\n');
writeFileSync(new URL('./fixture.json',import.meta.url),JSON.stringify({seededAt:now,ownerId:OWNER,webAccess:web.access,credentialId:id,passkeyPrivateJwk:privateJwk}));
console.log(JSON.stringify({seedRows:rows,tables:tables.length,seededAt:now}));
