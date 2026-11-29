// HTTP-boundary adversarial tests for the phone sign-in contract: request-key
// signature auth with no cookies on requester routes, bearer-only scan/decide,
// the rendezvous-bound scan route, and claim settlement over the sealed outcome.
import test from 'node:test';import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {DeviceSessionService} from '../src/device-sessions.js';
import {PhoneSigninService,APPROVE_ACTION} from '../src/phone-signin.js';
import {createPhoneSigninHttp} from '../src/phone-signin-http.js';
import {PasskeyService} from '../src/passkey-service.js';
import {CodeCipher} from '../src/code-cipher.js';
import {base64urlEncode} from '../src/tokens.js';
import {pkceChallenge,BrowserExchangeService} from '../src/browser-exchanges.js';
import {AccessRenewal} from '../src/access-renewal.js';
import {authenticator} from './passkey-fixture.js';
let T=1800000000000;const NOW=1800000000000,ORIGIN='https://otpanda.github.io';
async function setup(){
 const db=database();
 db.sqlite.prepare('INSERT INTO accounts(owner_id,created_at) VALUES(?,?)').run('owner',NOW);
 db.sqlite.prepare('INSERT INTO account_emails VALUES(?,?,?,?)').run('owner','owner@gmail.com',NOW,NOW);
 db.sqlite.prepare('INSERT INTO account_security(owner_id) VALUES(?)').run('owner');
 db.sqlite.prepare("INSERT INTO provider_identities(identity_id,owner_id,provider,issuer,subject,email,created_at) VALUES('id-owner','owner','google','https://accounts.google.com','owner','owner@gmail.com',?)").run(NOW);
 const pass=authenticator();
 db.sqlite.prepare('INSERT INTO passkey_credentials(credential_id,owner_id,public_key,counter,transports,device_type,backed_up,created_at) VALUES(?,?,?,?,?,?,?,?)').run(pass.credential.id,'owner',pass.credential.publicKey,0,'[]','singleDevice',0,NOW);
 const sessions=new DeviceSessionService(db,{clock:()=>T});
 const d=await sessions.issue({proof:{authMethod:'google',issuer:'https://accounts.google.com',subject:'owner',ownerId:'owner',generation:0,purpose:'authenticate',verifiedAt:NOW},clientKind:'web'});
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const cipher=new CodeCipher({keys:new Map([['v1',key]]),activeKeyId:'v1'});
 const service=new PhoneSigninService(db,{clock:()=>T,cipher,passkeys:new PasskeyService(db,{clock:()=>T})});
 const user={ownerId:'owner',deviceId:d.deviceId,generation:0};
 const http=createPhoneSigninHttp({service,db,origin:ORIGIN,resolveUser:async token=>token==='bearer-token'?user:null,clock:()=>T});
 const call=(path,init,addr='1.2.3.4')=>http.fetch(new Request('https://worker'+path,init),{clientAddress:addr});
 return {db,service,http,call,user,pass,cipher};
}
const post=(body,headers={})=>({method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(body)});
async function requestKey(){const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);const jwk=await crypto.subtle.exportKey('jwk',pair.publicKey);delete jwk.key_ops;delete jwk.ext;return{pair,jwk};}
const sign=async(pair,purpose,requestId,at)=>base64urlEncode(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,requestId,at])))));
async function begun(x,addr){const rk=await requestKey();const r=await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))}),addr);return{rk,b:await r.json()};}
async function scanned(x){const{rk,b}=await begun(x);const r=await x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}));assert.equal(r.status,200);const sc=await r.json();assert.equal(sc.status,'bound');assert.equal(new Set(sc.choices).size,3);const ans=await x.call('/auth/phone-signin/answer',post({request_id:b.requestId,at:NOW,signature:await sign(rk.pair,'answer',b.requestId,NOW)}));b.number=(await ans.json()).number;assert.ok(sc.choices.includes(b.number),'the shuffled set carries the correct number');return{rk,b};}
async function decided(x){const{rk,b}=await scanned(x);const ch=await x.call('/auth/phone-signin/challenge',post({request_id:b.requestId},{authorization:'Bearer bearer-token'}));assert.equal(ch.status,200);const issued=await ch.json();assert.equal(issued.kind,'passkey');const proof={kind:'passkey',token:issued.token,response:x.pass.assertion({expected:issued.options.challenge})};const r=await x.call('/auth/phone-signin/decide',post({request_id:b.requestId,number:b.number,proof,deny:false},{authorization:'Bearer bearer-token'}));assert.equal((await r.json()).status,'approved');return{rk,b};}

import {MAX_UNBOUND,MAX_BOUND_PER_OWNER,REQUEST_TTL} from '../src/phone-signin.js';
const count=(x,sql,...a)=>x.db.sqlite.prepare(sql).get(...a).n;
const insertPending=(x,n,{bound=false,owner='owner',prefix='p'}={})=>{const st=x.db.sqlite.prepare("INSERT INTO phone_signin_requests(request_id,request_key_jwk,pkce_challenge,status,created_at,expires_at,bound_owner_id,bound_device_id,bound_at) VALUES(?,?,?,?,?,?,?,?,?)");for(let i=0;i<n;i++)st.run(prefix+String(i).padStart(10,'0'),'{}','A'.repeat(43),'pending',T,T+REQUEST_TTL,bound?owner:null,bound?'dev':null,bound?T:null);};
test('unbound pool is a bounded conditional insert; bound requests do not consume it; exact boundary',async()=>{
 T=1800000000000;const x=await setup();
 assert.equal(MAX_UNBOUND,128);
 insertPending(x,200,{bound:true,prefix:'b'});
 insertPending(x,MAX_UNBOUND-1,{prefix:'u'});
 const rk=await requestKey(),ch=await pkceChallenge('v'.repeat(64));
 assert.ok(await x.service.begin({requestKeyJwk:rk.jwk,challenge:ch}),'127 unbound + 200 bound: still admitted');
 assert.equal(await x.service.begin({requestKeyJwk:rk.jwk,challenge:ch}),undefined,'128 unbound: refused');
 assert.equal(count(x,"SELECT count(*) n FROM phone_signin_requests WHERE status='pending' AND bound_owner_id IS NULL"),128);
 T+=REQUEST_TTL;assert.ok(await x.service.begin({requestKeyJwk:rk.jwk,challenge:ch}),'expired rows free the pool');
});
test('begin allowance is 8 per ingress address per request lifetime on the existing hashed limiter; other addresses are independent; window resets',async()=>{
 T=1800000000000;const x=await setup(),rk=await requestKey(),ch=await pkceChallenge('v'.repeat(64));
 const go=addr=>x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:ch}),addr);
 for(let i=0;i<8;i++){T+=1;assert.equal((await go('9.9.9.9')).status,200,'begin '+i);}
 // The generic 30/minute per-path limit is a separate bucket; 9th hits the begin allowance
 const r=await go('9.9.9.9');assert.equal(r.status,429);assert.ok(Number(r.headers.get('retry-after'))>0);
 assert.equal((await go('9.9.9.8')).status,200,'another address is independent');
 assert.equal(count(x,"SELECT count(*) n FROM rate_buckets WHERE bucket_key LIKE '%9.9.9.9%'"),0,'raw address is not stored');
 T=Math.ceil((T+1)/REQUEST_TTL)*REQUEST_TTL+1;assert.equal((await go('9.9.9.9')).status,200,'window rolled');
});
test('one address cannot fill the unbound pool: pool exhaustion needs many addresses',async()=>{
 T=1800000000000;const x=await setup(),rk=await requestKey(),ch=await pkceChallenge('v'.repeat(64));
 let ok=0;for(let i=0;i<40;i++){T+=1;const r=await x.call('/auth/phone-signin/begin',post({request_key_jwk:rk.jwk,challenge:ch}),'7.7.7.7');if(r.status===200)ok++;}
 assert.equal(ok,8);assert.ok(count(x,"SELECT count(*) n FROM phone_signin_requests WHERE status='pending'")<MAX_UNBOUND);
});
test('per-owner bound quota is atomic at scan, including concurrent scans; a refused scan leaves the request unbound and scannable later',async()=>{
 T=1800000000000;const x=await setup();assert.equal(MAX_BOUND_PER_OWNER,8);
 const reqs=[];for(let i=0;i<10;i++){reqs.push(await begun(x,'5.5.5.'+(i%3)));}
 const scan=b=>x.call('/auth/phone-signin/scan',post({request_id:b.requestId,rendezvous:b.rendezvous},{authorization:'Bearer bearer-token'}));
 const res=await Promise.all(reqs.map(({b})=>scan(b)));
 assert.equal(res.filter(r=>r.status===200).length,8);assert.equal(res.filter(r=>r.status!==200).length,2);
 assert.equal(count(x,"SELECT count(*) n FROM phone_signin_requests WHERE bound_owner_id='owner'"),8,'never more than 8 bound');
 const refused=reqs.filter((_,i)=>res[i].status!==200)[0].b;
 x.db.sqlite.prepare("UPDATE phone_signin_requests SET status='denied' WHERE bound_owner_id='owner' AND request_id=(SELECT request_id FROM phone_signin_requests WHERE bound_owner_id='owner' LIMIT 1)").run();
 assert.equal((await scan(refused)).status,200,'a freed bound slot admits the previously refused request');
});

test('missing or invalid ingress never shares an unknown bucket; IPv6 /64 rotation shares the existing quota',async()=>{
 T=NOW;const x=await setup(),rk=await requestKey(),payload=post({request_key_jwk:rk.jwk,challenge:await pkceChallenge('v'.repeat(64))});
 for(const addr of [null,'','unknown','bad host','2001:db8::bad::'])assert.equal((await x.http.fetch(new Request('https://worker/auth/phone-signin/begin',payload),{clientAddress:addr})).status,503);
 assert.equal(count(x,'SELECT count(*) n FROM rate_buckets'),0);
 for(let i=1;i<=8;i++)assert.equal((await x.call('/auth/phone-signin/begin',payload,'2001:db8:1:2::'+i)).status,200);
 assert.equal((await x.call('/auth/phone-signin/begin',payload,'2001:db8:1:2:ffff::8')).status,429);
 assert.equal((await x.call('/auth/phone-signin/begin',payload,'2001:db8:1:3::1')).status,200);
});
