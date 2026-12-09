// Phone sign-in HTTP boundary, UNMOUNTED: the worker owns routing and the
// authenticated-session resolver. Concrete contract:
// - begin/status/answer/claim are REQUEST-KEY authenticated (fresh signature,
//   plus PKCE on claim): no cookies are read or required, no Origin or CSRF
//   check applies, so a native client and a reloaded web SPA work identically
//   and a reload loses nothing. CORS headers reflect the configured app origin
//   for browser fetch; their absence never authorizes anything.
// - scan/decide are APPROVER-BEARER authenticated (resolveUser on the
//   Authorization header, never the body). This service reads no ambient
//   cookie authority, so no CSRF token exists here.
// - claim (web) delivers a one-use browser exchange code; the SPA redeems it
//   through the EXISTING first-party bootstrap (browser-exchanges), which owns
//   the first-party refresh cookie and the app callback. claim
//   (desktop/android) returns the native outcome; renewal is the existing
//   signed-nonce native profile keyed by the request key pair. An identical
//   retry returns the identical sealed outcome; drift returns grantState
//   'unavailable'.
import {json,securityHeaders,takeRateLimit} from './sessions.js';
import {bearerToken} from './http.js';
import {REQUEST_TTL} from './phone-signin.js';
import {parsePlatform} from './platform-report.js';
import {canonicalClientAddress} from './client-address.js';
const BEGIN_PER_ADDRESS=8;
const WAIT_TICKET=/^ps1\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{43})$/;
const WAIT_SUBPROTOCOL='otpanda.v1';
const SHAPE={
 begin:[['challenge','request_key_jwk'],['challenge','instant','request_key_jwk']],
 time:[],
 presentation:['request_id'],
 status:['at','request_id','signature'],
 answer:['at','request_id','signature'],
 scan:['rendezvous','request_id'],
 'scan-approve':['rendezvous','request_id'],
 pending:[],
 'wait-ticket':['at','request_id','signature'],
 challenge:[['request_id'],['key_id','request_id']],
 decide:['deny','number','proof','request_id'],
 claim:[['at','claim_nonce','kind','request_id','signature','verifier'],['at','claim_nonce','kind','platform','request_id','signature','verifier']],
};
async function boundedText(request,max){const reader=request.body?.getReader();if(!reader)return '';const chunks=[];let size=0;try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>max){await reader.cancel();return undefined;}chunks.push(value);}return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(chunks.flatMap(c=>Array.from(c))));}catch{return undefined;}finally{reader.releaseLock();}}
async function body(request,shape){
 if(request.headers.get('content-type')!=='application/json'||Number(request.headers.get('content-length')??0)>8192)return undefined;
 const text=await boundedText(request,8192);if(text===undefined)return undefined;
 let data;try{data=JSON.parse(text);}catch{return undefined;}
 if(!data||Array.isArray(data)||typeof data!=='object')return undefined;
 const keys=Object.keys(data).sort();
 const shapes=Array.isArray(shape[0])?shape:[shape];
 if(!shapes.some(s=>keys.length===s.length&&s.every((k,i)=>keys[i]===k)))return undefined;
 return data;
}
export function createPhoneSigninHttp({service,db,origin,resolveUser,connect=null,clock=Date.now}={}){
 if(!service||!db||typeof origin!=='string')throw new TypeError('Phone sign-in dependencies required');
 return {async fetch(request,{clientAddress}={}){
  clientAddress=canonicalClientAddress(clientAddress);
  const url=new URL(request.url);
  const path=url.pathname.replace(/^\/auth\/phone-signin\//,'');
  const oc=request.headers.get('origin');
  const cors=oc===origin?{'Access-Control-Allow-Origin':origin,'Vary':'Origin'}:{};
  if(request.method==='OPTIONS'){
   if(oc!==origin)return json({error:'forbidden'},403);
   const headers=request.headers.get('access-control-request-headers')?.toLowerCase().split(',').map(v=>v.trim())??[];
   if(request.headers.get('access-control-request-method')!=='POST'||headers.some(h=>!(h==='content-type'||h==='authorization')))return json({error:'forbidden'},403);
   return new Response(null,{status:204,headers:{...securityHeaders,...cors,'Access-Control-Allow-Methods':'POST','Access-Control-Allow-Headers':'Authorization, Content-Type'}});
  }
  if(path==='wait'){
   // Requester wait socket: GET upgrade only, one-use signed-minted ticket in
   // Sec-WebSocket-Protocol (never in a URL). Without a wired connect the
   // route does not exist. The socket is content-free: on connect the client
   // re-reads signed status, then waits for 'changed'.
   if(typeof connect!=='function')return json({error:'not_found'},404,cors);
   if(request.method!=='GET'||request.headers.get('upgrade')?.toLowerCase()!=='websocket')return json({error:'method_not_allowed'},405,cors);
   if(url.search)return json({error:'not_found'},404,cors);
   const offered=(request.headers.get('sec-websocket-protocol')??'').split(',').map(v=>v.trim()).filter(Boolean);
   const match=offered.length===2&&offered[0]===WAIT_SUBPROTOCOL?WAIT_TICKET.exec(offered[1]):null;
   if(!match)return json({error:'invalid_request'},400,cors);
   if(typeof clientAddress!=='string'||!clientAddress||clientAddress.length>128)return json({error:'unavailable'},503);
   const wlimit=await takeRateLimit(db,'phone-signin:wait:'+clientAddress,{now:clock(),limit:30});
   if(!wlimit.allowed)return json({error:'rate_limited'},429,{'Retry-After':String(wlimit.retryAfter),...cors});
   const now=clock();
   const secretDigest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(match[2])))).map(b=>b.toString(16).padStart(2,'0')).join('');
   const row=await db.prepare('DELETE FROM phone_signin_wait_tickets WHERE ticket_id=?1 AND secret_digest=?2 AND expires_at>?3 AND close_at>?3 RETURNING request_id,close_at').bind(match[1],secretDigest,now).first();
   if(!row)return json({error:'invalid_grant'},401,cors);
   return connect({requestId:row.request_id,closeAt:row.close_at},request);
  }
  if(request.method!=='POST'||!SHAPE[path]||url.search)return json({error:'not_found'},404,cors);
  if(typeof clientAddress!=='string'||!clientAddress||clientAddress.length>128)return json({error:'unavailable'},503);
  const limit=await takeRateLimit(db,'phone-signin:'+path+':'+clientAddress,{now:clock(),limit:path==='time'?120:30});
  if(!limit.allowed)return json({error:'rate_limited'},429,{'Retry-After':String(limit.retryAfter),...cors});
  if(path==='time'){
   if(Number(request.headers.get('content-length')??0)>8192)return json({error:'invalid_request'},400,cors);
   // Content-free clock read for a skewed requester. Own limiter bucket (per path), body never read, so a client
   // that omits the body and Content-Type (the native adapter does for empty bodies) works. The signature window is unchanged.
   return json({serverNow:service.now()},200,{...cors,'Cache-Control':'no-store'});
  }
  const data=await body(request,SHAPE[path]);
  if(data===undefined)return json({error:'invalid_request'},400,cors);
  if(path==='begin'){
   // Fixed-window begin allowance per ingress address over the request lifetime (existing hashed rate_buckets, no new retention).
   const pend=await takeRateLimit(db,'phone-signin:begin-pending:'+clientAddress,{now:clock(),limit:BEGIN_PER_ADDRESS,windowMs:REQUEST_TTL});
   if(!pend.allowed)return json({error:'rate_limited'},429,{'Retry-After':String(pend.retryAfter),...cors});
   if('instant' in data&&data.instant!==true)return json({error:'invalid_request'},400,cors);
   const r=await service.begin({requestKeyJwk:data.request_key_jwk,challenge:data.challenge,instant:data.instant===true});
   return r?json(r,200,cors):json({error:'invalid_request'},400,cors);
  }
  if(path==='scan'||path==='scan-approve'||path==='decide'||path==='challenge'||path==='pending'||path==='presentation'){
   const user=await resolveUser(bearerToken(request.headers.get('authorization')));
   if(!user)return json({error:'invalid_grant'},401,cors);
   // Mixed-version guard: a request is either an instant (QR approves at once) or a legacy number request. An approver
   // app of the other generation gets an explicit update-required answer instead of a ticket that can never finish.
   if(path==='scan'||path==='scan-approve'||path==='decide'){
    const mode=await service.requestMode({requestId:data.request_id});
    if(mode!==undefined&&(path==='scan-approve')!==mode)return json({error:'update_required'},426,{...cors,'Cache-Control':'no-store'});
   }
   const r=path==='presentation'?await service.presentation({user,requestId:data.request_id}):path==='scan-approve'
    ?await service.scanApprove({user,requestId:data.request_id,rendezvous:data.rendezvous}):path==='scan'
    ?await service.scan({user,requestId:data.request_id,rendezvous:data.rendezvous})
    :path==='decide'
    ?await service.decide({user,requestId:data.request_id,number:data.number??undefined,proof:data.proof??undefined,deny:data.deny===true})
    :path==='pending'
    ?await service.pending({user})
    :await service.beginApproverProof({user,requestId:data.request_id,keyId:data.key_id});
   return r?json(r,200,cors):json({error:'invalid_grant'},401,cors);
  }
  if(path==='wait-ticket'){
   const r=await service.waitTicket({requestId:data.request_id,at:data.at,signature:data.signature});
   return r?json(r,200,{...cors,'Cache-Control':'no-store'}):json({error:'invalid_grant'},401,cors);
  }
  if(path==='status'||path==='answer'){
   const r=path==='status'?await service.status({requestId:data.request_id,at:data.at,signature:data.signature}):await service.answer({requestId:data.request_id,at:data.at,signature:data.signature});
   return r?json(r,200,cors):json({error:'invalid_grant'},401,cors);
  }
  if(path==='claim'){
   // The platform report is optional (older clients send none). Malformed is refused before anything is spent.
   const platform=parsePlatform(data.platform,{kind:data.kind});if(platform===null)return json({error:'invalid_request'},400,cors);
   const r=await service.claim({requestId:data.request_id,verifier:data.verifier,claimNonce:data.claim_nonce,at:data.at,signature:data.signature,kind:data.kind,platform});
   return r?json({...r,serverNow:service.now()},200,cors):json({error:'invalid_grant'},401,cors);
  }
  return json({error:'not_found'},404,cors);
 }};
}
