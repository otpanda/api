import {silentPost,appFailure} from './silent-bridge.js';
// First-party restore boundary. No login/session creation or native clients.
import {cookie,readCookie,json,securityHeaders,takeRateLimit} from './sessions.js';
import {generateAccessToken} from './tokens.js';
import {bearerToken} from './http.js';
export const PHONE_LOGOUT_PATH='/auth/phone-session/logout';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',REDIRECT=APP+'/app/';
export const REFRESH_COOKIE='__Host-otpanda_device';
const CSRF='__Host-otpanda_restore';
// One CSRF cookie per restore attempt (named by the attempt's own opaque state), so
// two tabs restoring at once cannot overwrite each other's cookie. The value must
// still equal the form's csrf field; nothing about the check is relaxed.
const csrfCookie=state=>CSRF+'_'+state;
const MAX_RESTORE_ATTEMPTS=8;
const attemptNames=request=>new Set((request.headers.get('cookie')??'').split(';').map(v=>v.trim().split('=')[0]).filter(n=>n.startsWith(CSRF+'_')));
const OPAQUE=/^[A-Za-z0-9_-]{43}$/;
const STATE=/^[A-Za-z0-9_-]{32,128}$/;
const cors={'Access-Control-Allow-Origin':APP,'Vary':'Origin'};
function parameters(data){
 if([...data.keys()].some(k=>!['challenge','state','redirect_uri','csrf','restore_v'].includes(k)))return;
 if(['challenge','state','redirect_uri'].some(k=>data.getAll(k).length!==1))return;
 if(data.has('restore_v')&&(data.getAll('restore_v').length!==1||data.get('restore_v')!=='1'))return;
 const challenge=data.get('challenge'),state=data.get('state'),redirectUri=data.get('redirect_uri');
 if(!OPAQUE.test(challenge)||!STATE.test(state)||redirectUri!==REDIRECT)return;
 return {challenge,state,redirectUri,modern:data.get('restore_v')==='1'};
}
async function boundedText(request,max){const reader=request.body?.getReader();if(!reader)return '';const chunks=[];let size=0;try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>max){await reader.cancel();return undefined;}chunks.push(value);}return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(chunks.flatMap(c=>Array.from(c))));}catch{return undefined;}finally{reader.releaseLock();}}
function html(body,status=200,extra={}){return new Response('<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>OTPanda</title></head><body><main>'+body+'<p>Your saved session has not been changed.</p><p><a href="'+REDIRECT+'">Return to OTPanda</a></p></main></body></html>',{status,headers:{...securityHeaders,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'",...extra}});}
// A duplicate attempt cookie must never fall through to a legacy cookie.
function interrupted(p){return p.modern?appFailure(p.state,'restart'):html('<h1>Sign-in was interrupted</h1><p>Return to OTPanda to try again.</p>',403);}
function restoreCsrf(request,state){const name=csrfCookie(state),present=(request.headers.get('cookie')??'').split(';').some(v=>v.trim().split('=')[0]===name);return readCookie(request,present?name:CSRF);}
export function createBrowserSessionHttp({sessions,exchanges,renewals,db,clock=Date.now}={}){
 if(!sessions||!exchanges||!db)throw new TypeError('Session dependencies required');
 return {async fetch(request,{clientAddress}={}){
  const url=new URL(request.url);
  if(url.origin!==API)return json({error:'not_found'},404);
  const renew=url.pathname==='/auth/renew',logout=url.pathname===PHONE_LOGOUT_PATH;
  if(!['/auth/restore','/auth/exchange',PHONE_LOGOUT_PATH,...(renewals?['/auth/renew']:[])].includes(url.pathname))return json({error:'not_found'},404);
  const exchange=url.pathname==='/auth/exchange'||renew||logout;
  const origin=request.headers.get('origin');
  if(exchange&&origin!==APP)return json({error:'forbidden'},403);
  if(exchange&&request.method==='OPTIONS'){
   const headers=request.headers.get('access-control-request-headers')?.toLowerCase().split(',').map(v=>v.trim())??[];
   if(request.headers.get('access-control-request-method')!=='POST'||headers.some(h=>!(h==='content-type'||((renew||logout)&&h==='authorization'))))return json({error:'forbidden'},403);
   return new Response(null,{status:204,headers:{...securityHeaders,...cors,'Access-Control-Allow-Methods':'POST','Access-Control-Allow-Headers':renew||logout?'Authorization, Content-Type':'Content-Type'}});
  }
  if((exchange&&request.method!=='POST')||(!exchange&&!['GET','POST'].includes(request.method)))return json({error:'method_not_allowed'},405);
  // Address is supplied by trusted runtime metadata, never forwarded headers.
  if(typeof clientAddress!=='string'||!clientAddress||clientAddress.length>128)return json({error:'unavailable'},503);
  const limit=await takeRateLimit(db,'browser-session:'+url.pathname+':'+clientAddress,{now:clock(),limit:30});
  if(!limit.allowed)return json({error:'rate_limited'},429,{'Retry-After':String(limit.retryAfter),...(exchange?cors:{})});
  if(logout){
   // Phone-delegated web session self-logout: bearer only, empty body, no query. The device is the bearer's own.
   if(url.search||request.headers.has('content-length')&&request.headers.get('content-length')!=='0'||request.headers.get('content-type')!==null)return json({error:'invalid_request'},400,cors);
   const token=bearerToken(request.headers.get('authorization'));if(!token)return json({error:'invalid_grant'},401,cors);
   if(await boundedText(request,16)!=='')return json({error:'invalid_request'},400,cors);
   return (await sessions.logoutDelegated(token))?new Response(null,{status:204,headers:{...securityHeaders,...cors,'Cache-Control':'no-store'}}):json({error:'invalid_grant'},401,cors);
  }
  if(exchange){
   if(url.search||request.headers.get('content-type')!=='application/json'||Number(request.headers.get('content-length')??0)>4096)return json({error:'invalid_request'},400,cors);
   const text=await boundedText(request,4096);if(text===undefined)return json({error:'invalid_request'},400,cors);
   let data;try{data=JSON.parse(text);}catch{return json({error:'invalid_request'},400,cors);}
   // Optional opt-in to the 15 minute access life. Absent = previous 5 minutes, so older open tabs keep working.
   let accessMs=300000;
   if(data&&typeof data==='object'&&!Array.isArray(data)&&Object.hasOwn(data,'access_window')){
    if(data.access_window!==900)return json({error:'invalid_request'},400,cors);
    accessMs=900000;data={...data};delete data.access_window;
   }
   if(renew){
    const shape=data&&!Array.isArray(data)?Object.keys(data).sort().join(','):'';
    const resume=shape==='expires_at,handle_id,lineage_id,signature';
    if(!resume&&shape!=='expires_at,lineage_id,signature')return json({error:'invalid_request'},400,cors);
    if(typeof data.lineage_id!=='string'||!/^[A-Za-z0-9_-]{8,64}$/.test(data.lineage_id)||(resume&&(typeof data.handle_id!=='string'||!/^[A-Za-z0-9_-]{8,64}$/.test(data.handle_id))))return json({error:'invalid_request'},400,cors);
    // Resume carries no bearer at all: an expired access token is never read or accepted.
    const token=resume?undefined:bearerToken(request.headers.get('authorization'));if(!resume&&!token)return json({error:'invalid_grant'},401,cors);
    if(resume&&request.headers.get('authorization')!==null)return json({error:'invalid_request'},400,cors);
    // Per-lineage ceiling on top of the per-address one; failures and successes both count.
    if(!(await takeRateLimit(db,'renew:lineage:'+data.lineage_id,{now:clock(),limit:20})).allowed)return json({error:'rate_limited'},429,cors);
    const r=resume?await renewals.resume({lineageId:data.lineage_id,handleId:data.handle_id,signature:data.signature,expiresAt:data.expires_at,accessMs}):await renewals.renew({token,lineageId:data.lineage_id,signature:data.signature,expiresAt:data.expires_at,accessMs});
    if(r.status==='renewed')return json({access:r.access,accessExpiresAt:r.accessExpiresAt,renewal:r.renewal},200,cors);
    if(r.status==='stale-head')return json({error:'renewed_elsewhere',handleId:r.handleId},409,cors);
    return r.status==='renewed-elsewhere'?json({error:'renewed'},409,cors):json({error:'invalid_grant'},401,cors);
   }
   const keys=data&&!Array.isArray(data)?Object.keys(data).sort().join(','):'';
   if(!data||Array.isArray(data)||!['code,redirect_uri,verifier','code,redirect_uri,renewal_key,verifier'].includes(keys))return json({error:'invalid_request'},400,cors);
   const result=await exchanges.exchange({code:data.code,verifier:data.verifier,redirectUri:data.redirect_uri,...(keys.includes('renewal_key')?{renewalKey:data.renewal_key}:{}),accessMs});
   return result?json(result,200,cors):json({error:'invalid_grant'},401,cors);
  }
  if(request.method==='GET'){
   const p=parameters(url.searchParams);if(!p||url.searchParams.has('csrf'))return html('<h1>Invalid restoration request</h1>',400);
   // Bound abandoned cookies without deleting another tab's in-flight attempt.
   const names=attemptNames(request);if(!names.has(csrfCookie(p.state))&&names.size>=MAX_RESTORE_ATTEMPTS)return interrupted(p);
   const csrf=generateAccessToken().token;
   // All interpolated query values have narrow alphabets or a fixed constant.
   return silentPost('/auth/restore',{challenge:p.challenge,state:p.state,redirect_uri:REDIRECT,csrf,...(p.modern?{restore_v:'1'}:{})},{'Set-Cookie':cookie(csrfCookie(p.state),csrf,300)});
  }
  if(origin!==API||url.search||request.headers.get('content-type')!=='application/x-www-form-urlencoded')return html('<h1>Request not allowed</h1>',403);
  const text=await boundedText(request,2048);if(text===undefined)return html('<h1>Invalid request</h1>',400);
  const data=new URLSearchParams(text),p=parameters(data),csrf=p?restoreCsrf(request,p.state):undefined;
  if(!p)return html('<h1>Invalid restoration request</h1>',400);
  // Fixed app destination only. The app must independently bind state before retrying.
  // No refresh rotation, deletion, or grant minting occurs on this branch.
  if(data.getAll('csrf').length!==1||!csrf||csrf.length>200||data.get('csrf')!==csrf)return interrupted(p);
  const refresh=readCookie(request,REFRESH_COOKIE),result=await sessions.rotate(refresh,{clientKind:'web'});
  // These forms completed verification, even when refresh was unavailable. Retire
  // only their attempt cookie so retries cannot accumulate abandoned slots.
  if(result.status==='retry')return appFailure(p.state,'retry',{'Set-Cookie':cookie(csrfCookie(p.state),'',0)});
  if(result.status!=='rotated'){const r=appFailure(p.state,'sign-in',{'Set-Cookie':cookie(REFRESH_COOKIE,'',0)});r.headers.append('Set-Cookie',cookie(csrfCookie(p.state),'',0));return r;}
  const headers=new Headers({...securityHeaders,'Set-Cookie':cookie(REFRESH_COOKIE,result.refresh,Math.max(0,Math.floor((result.refreshExpiresAt-clock())/1000)))});
  headers.append('Set-Cookie',cookie(csrfCookie(p.state),'',0));
  const grant=await exchanges.mint({deviceId:result.deviceId,challenge:p.challenge,redirectUri:REDIRECT});
  if(!grant){headers.set('Location',REDIRECT+'#'+new URLSearchParams({auth:'restart',state:p.state}));return new Response(null,{status:303,headers});}
  const target=new URL(REDIRECT);target.hash=new URLSearchParams({code:grant.code,state:p.state}).toString();
  headers.set('Location',target.href);return new Response(null,{status:303,headers});
 }};
}
