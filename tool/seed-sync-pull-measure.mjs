// Measures one snapshot page and one pull at the current page size against real D1
// semantics (the local SQLite helper), so the per-request bound in src/seed-sync.js is
// decided by a count rather than a guess. See otpanda/app#749.
//
// Query counts and response sizes are the same everywhere: the statements are the
// code's own, so the count does not depend on which D1 build answers. CPU and wall
// time do depend on the plan, and this script does not measure them; measure those
// against the deployed Worker.
//
// Usage: node tool/seed-sync-pull-measure.mjs [entries]
import {database} from '../test/sqlite-helper.js';
import {SeedCipher} from '../src/seed-cipher.js';
import {TotpSeedStore} from '../src/totp-seeds.js';
import {SeedSync,MAX_PULL,SNAPSHOT_CAP,seedSyncEnrollAction} from '../src/seed-sync.js';
import {seedSyncProofMessage} from '../src/seed-sync-proof.js';
import {base64urlEncode} from '../src/tokens.js';

const VAULT = Number(process.argv[2] ?? 250);
const NOW = 1800000000000, INSTALL = 'i'.repeat(22);
const cipher = new SeedCipher({keys:new Map([['t',await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt'])]]),activeKeyId:'t'});

// One D1 round trip per run/all/first/raw call and per batch, as the per-invocation limit counts them.
function counted(raw){
  const real=new WeakMap(),c={n:0,rowsRead:0,rowsWritten:0};
  const add=r=>{const m=r?.meta;if(m){c.rowsRead+=m.rows_read??0;c.rowsWritten+=m.rows_written??0;}return r;};
  const wrap=st=>{const p=new Proxy(st,{get(t,k){if(k==='bind')return(...a)=>wrap(t.bind(...a));if(['run','all','raw'].includes(k))return async(...a)=>{c.n++;return add(await t[k](...a));};if(k==='first')return(...a)=>{c.n++;return t[k](...a);};const v=t[k];return typeof v==='function'?v.bind(t):v;}});real.set(p,st);return p;};
  return {c,db:{prepare:sql=>wrap(raw.prepare(sql)),batch:async s=>{c.n++;const r=await raw.batch(s.map(x=>real.get(x)??x));r.forEach(add);return r;}}};
}

async function fixture(){
  const db=database(),sq=db.sqlite;
  sq.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run('owner',NOW);
  sq.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run('owner');
  sq.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)').run('cred','owner',new Uint8Array([1]),0,'[]','singleDevice',0,NOW);
  sq.prepare("INSERT INTO device_sessions(device_id,owner_id,credential_id,provider_identity_id,generation,client_kind,created_at,last_used_at,expires_at) VALUES('dev','owner','cred',NULL,0,'android',0,0,9999999999999)").run();
  const {c,db:countedDb}=counted(db);
  const svc=new SeedSync({db:countedDb,cipher,clock:()=>NOW}),seeds=new TotpSeedStore(db,cipher),user={ownerId:'owner',deviceId:'dev',generation:0};
  const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),j=await crypto.subtle.exportKey('jwk',kp.publicKey);
  const sign=async(p,ch)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},kp.privateKey,seedSyncProofMessage(p,ch))));
  const addEntry=async id=>{sq.prepare("INSERT OR IGNORE INTO services(service_id,name) VALUES('custom-totp','A')").run();
    sq.prepare('INSERT INTO entries(entry_id,owner_id,service_id,label,created_at) VALUES(?,?,?,?,?)').run(id,'owner','custom-totp','Synthetic '+id,NOW);
    return seeds.putSeed('owner',id,{secret:Uint8Array.from({length:20},(_,i)=>i+1),algorithm:'SHA-1',digits:6,period:30},NOW);};
  const keyId=[...crypto.getRandomValues(new Uint8Array(16))].map(b=>b.toString(16).padStart(2,'0')).join('');
  const action=await seedSyncEnrollAction({ownerId:'owner',installId:INSTALL,keyId,publicJwk:{kty:j.kty,crv:j.crv,x:j.x,y:j.y},generation:0});
  const eb=await svc.enrollBegin({user,installId:INSTALL,keyId,publicJwk:{kty:j.kty,crv:j.crv,x:j.x,y:j.y},strongProof:{purpose:'step-up',ownerId:'owner',generation:0,credentialId:'cred',actionDigest:action,verifiedAt:NOW}});
  await svc.enrollFinish({user,token:eb.token,signature:await sign('seed-sync-enroll',eb.challenge)});
  return {svc,user,keyId,sign,c,addEntry,close:()=>sq.close()};
}

const f=await fixture();
try{
  for(let i=0;i<VAULT;i++)await f.addEntry('k'+String(i).padStart(4,'0'));
  const measure=async(label,fn)=>{
    const q0=f.c.n;
    const out=await fn();
    const bytes=Buffer.byteLength(JSON.stringify(out));
    return {out,row:{label,queries:f.c.n-q0,bytes,entries:Array.isArray(out?.entries)?out.entries.length:undefined,complete:out?.complete}};
  };
  const page=async after=>{const ch=await f.svc.snapshotBegin({user:f.user,keyId:f.keyId,epoch:1});return f.svc.snapshotFinish({user:f.user,token:ch.token,signature:await f.sign('seed-sync-snapshot',ch.challenge),after});};
  const rows=[];
  let after=null,pages=0,total=0,first=null;
  for(;;){
    const {out,row}=await measure('snapshot page '+(pages+1),()=>page(after));
    pages++;rows.push(row);total+=row.entries??0;first??=out;
    if(row.complete)break;
    after=out.nextAfter;
    if(pages>50)throw Error('paging did not terminate');
  }
  const wanted=first.entries.slice(0,MAX_PULL).map(({entryId,seedVersion})=>({entryId,seedVersion}));
  const pulled=await measure('pull of '+wanted.length+' entries',async()=>{
    const eph=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
    const raw=base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw',eph.publicKey)));
    const b=await f.svc.batchBegin({user:f.user,keyId:f.keyId,epoch:1,ephemeralKey:raw,entries:wanted});
    return f.svc.batchFinish({user:f.user,token:b.token,signature:await f.sign('seed-sync-batch',b.challenge)});
  });
  const report={vault:VAULT,pageSize:SNAPSHOT_CAP,maxPull:MAX_PULL,pageCount:pages,entriesListedAcrossPages:total,pages:rows,pull:pulled.row};
  console.log(JSON.stringify(report,null,2));
  console.log('\nD1 queries per request (the per-invocation limit is 50):');
  for(const r of [...rows,pulled.row])console.log('  '+r.label.padEnd(26)+' queries='+String(r.queries).padStart(3)+' bytes='+r.bytes+(r.entries===undefined?'':' entries='+r.entries));
} finally { f.close(); }
