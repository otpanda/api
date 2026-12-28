// Drives the deployed synthetic Worker with real HTTP: phone sign-in (begin, scan, answer, challenge, decide, claim), exchange,
// then renew (current head, stale-head 409), reads and phone logout. Records edge request/isolate identity for CPU correlation.
// Wall time is recorded only as context, never as CPU.
import {readFileSync,writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {webcrypto as crypto} from 'node:crypto';
import {authenticator} from './authn.mjs';
import {renewalMessage,resumeMessage} from '../../src/access-renewal.js';
import {pkceChallenge} from '../../src/browser-exchanges.js';
import {base64urlEncode} from '../../src/tokens.js';
import {waitForReady} from '../ready.mjs';
const fx=JSON.parse(readFileSync(new URL('./fixture.json',import.meta.url),'utf8')),base=process.argv[2],ROUNDS=Number(process.argv[3]??3),APP='https://otpanda.github.io',RU='https://otpanda.github.io/app/';
assert.ok(/^https:\/\/|^http:\/\/127\.0\.0\.1:/.test(base),'Unsafe base');
const pass=authenticator(fx.passkeyPrivateJwk,fx.credentialId);let counter=0;
const results=[],pause=ms=>new Promise(r=>setTimeout(r,ms)),b64=u=>base64urlEncode(new Uint8Array(u));
async function call(kind,method,path,{body,bearer,expect}={}){
 const headers={Origin:APP};if(bearer)headers.Authorization='Bearer '+bearer;if(body!==undefined)headers['Content-Type']='application/json';
 const res=await fetch(base+path,{method,headers,...(body!==undefined?{body:JSON.stringify(body)}:{})});
 const text=await res.text();let data=null;try{data=text?JSON.parse(text):null;}catch{}
 const r={kind,status:res.status,requestId:res.headers.get('x-qual-request-id'),isolateId:res.headers.get('x-qual-isolate-id'),requestOrdinal:Number(res.headers.get('x-qual-ordinal')),wallMs:Number(res.headers.get('x-qual-wall-ms'))};
 results.push(r);console.log(JSON.stringify(r));
 if(expect!==undefined)assert.equal(res.status,expect,kind+' unexpected HTTP '+res.status+' '+text.slice(0,120));
 await pause(2000);return data;
}
const ecKey=async()=>{const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);return {pair,jwk:(({kty,crv,x,y})=>({kty,crv,x,y}))(await crypto.subtle.exportKey('jwk',pair.publicKey)),raw:b64(await crypto.subtle.exportKey('raw',pair.publicKey))};};
const sig=async(k,bytes)=>b64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k.pair.privateKey,bytes));
const phoneSig=(k,purpose,id,at)=>sig(k,new TextEncoder().encode(JSON.stringify(['otpanda-phone-signin-v1',purpose,id,at])));
async function signIn(){
 const rk=await ecKey(),verifier=Buffer.from(crypto.getRandomValues(new Uint8Array(48))).toString('base64url');
 const b=await call('signin-begin','POST','/auth/phone-signin/begin',{body:{request_key_jwk:rk.jwk,challenge:await pkceChallenge(verifier)},expect:200});
 await call('signin-scan','POST','/auth/phone-signin/scan',{body:{request_id:b.requestId,rendezvous:b.rendezvous},bearer:fx.webAccess,expect:200});
 const answerAt=Date.now();
 const ans=await call('signin-answer','POST','/auth/phone-signin/answer',{body:{request_id:b.requestId,at:answerAt,signature:await phoneSig(rk,'answer',b.requestId,answerAt)},expect:200});
 const at=Date.now();
 const ch=await call('signin-challenge','POST','/auth/phone-signin/challenge',{body:{request_id:b.requestId},bearer:fx.webAccess,expect:200});
 const proof={kind:'passkey',token:ch.token,response:pass.assertion({expected:ch.options.challenge,counter:++counter})};
 const d=await call('signin-decide','POST','/auth/phone-signin/decide',{body:{request_id:b.requestId,number:ans.number,proof,deny:false},bearer:fx.webAccess,expect:200});
 assert.equal(d.status,'approved');
 const t=Date.now(),claim=await call('signin-claim','POST','/auth/phone-signin/claim',{body:{request_id:b.requestId,verifier,claim_nonce:'n'.repeat(16),at:t,signature:await phoneSig(rk,'claim',b.requestId,t),kind:'web'},expect:200});
 assert.equal(claim.outcome,'claimed');
 const renewal=await ecKey();
 const e=await call('exchange','POST','/auth/exchange',{body:{code:claim.exchange,redirect_uri:RU,verifier,renewal_key:renewal.raw},expect:200});
 assert.ok(e.access&&e.renewal?.lineageId);
 return {access:e.access,lineageId:e.renewal.lineageId,handle:e.renewal.handleId,renewal};
}
async function renew(s){const expiresAt=Date.now()+30000;const r=await call('renew','POST','/auth/renew',{body:{lineage_id:s.lineageId,expires_at:expiresAt,signature:await sig(s.renewal,renewalMessage({lineageId:s.lineageId,handleId:s.handle,expiresAt}))},bearer:s.access,expect:200});s.access=r.access;s.prevHandle=s.handle;s.handle=r.renewal.handleId;}
async function staleResume(s){const expiresAt=Date.now()+30000;const r=await call('renew-stale-head','POST','/auth/renew',{body:{lineage_id:s.lineageId,handle_id:s.prevHandle,expires_at:expiresAt,signature:await sig(s.renewal,resumeMessage({lineageId:s.lineageId,handleId:s.prevHandle,expiresAt}))},expect:409});assert.equal(r.error,'renewed_elsewhere');assert.equal(r.handleId,s.handle);}
const reads=s=>['/v1/manage/session','/v1/manage/workspace/bootstrap','/v1/manage/entries','/v1/manage/active-codes'];
// Wait for the deployed route before the first real request. The probe is read-only and answers from the fixture
// itself, so nothing here can be replayed: this driver has made no mutating call yet.
await waitForReady(base);
assert.ok(Date.now()-fx.seededAt<480000,'Seed is older than 8 minutes; reseed');
for(let i=0;i<ROUNDS;i++){
 const s=await signIn();
 for(const p of reads())await call('read '+p,'GET',p,{bearer:s.access,expect:200});
 await renew(s);await renew(s);await staleResume(s);
 for(const p of reads())await call('read '+p,'GET',p,{bearer:s.access,expect:200});
 await call('phone-logout','POST','/auth/phone-session/logout',{bearer:s.access,expect:204});
 await call('post-logout-session','GET','/v1/manage/session',{bearer:s.access,expect:401});
}
writeFileSync(new URL('./phone-result.json',import.meta.url),JSON.stringify({scope:'Phone sign-in through the deployed outer Worker, exchange, renew, stale-head, reads, logout. Wall is context only; tail cpuTime is the CPU evidence.',rounds:ROUNDS,results},null,2));
