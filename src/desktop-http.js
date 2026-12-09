// Desktop session HTTP boundary, NOT mounted (integrator mounts; see CONTRACT). No cookies, no CORS headers on
// token routes, no wildcard, no credentials. begin is called by the signed-in WEB app (web bearer, exact APP
// Origin) after an explicit confirmation click and returns the loopback redirect with the one-use code in the
// URL QUERY (the OS browser hands the callback to the desktop listener as a URL; a fragment never reaches a
// loopback HTTP listener). exchange/challenge/renew/logout carry NO Origin at all: a desktop app is not a web
// origin and sends none; they are authenticated by possession (signed nonce) or, for logout via bearer, the
// desktop access token.
import {json,takeRateLimit} from './sessions.js';
import {bearerToken} from './http.js';
import {createDeviceSessionAuth} from './device-session-auth.js';
import {importRenewalKey} from './access-renewal.js';
import {DESKTOP_DOMAIN,desktopRedirect} from './native-sessions.js';
import {parsePlatform} from './platform-report.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',OPAQUE=/^[A-Za-z0-9_-]{43}$/;
const cors={'Access-Control-Allow-Origin':APP,Vary:'Origin'},nostore={'Cache-Control':'no-store'};
const fail=(status,error,extra={})=>json({error},status,{...nostore,...extra});
async function body(request,keys,max=4096){
 if(request.headers.get('content-type')!=='application/json'||Number(request.headers.get('content-length')??0)>max)return undefined;
 const text=await request.text();if(text.length>max)return undefined;let d;try{d=JSON.parse(text);}catch{return undefined;}
 return d&&typeof d==='object'&&!Array.isArray(d)&&keys.includes(Object.keys(d).sort().join(','))?d:undefined;
}
// redirect_uri is the FULL loopback URI the desktop app is listening on, validated against the desktop pattern:
// literal 127.0.0.1, ephemeral port, one /cb/<16-64 b64url> path segment, no query/fragment/userinfo, href===uri.
// Unlike the extension boundary there is no server-side redirect registry and no redirect KEY: the desktop app
// picks its own ephemeral listener and must get the code back at exactly the URI it named.
export function createDesktopHttp({sessions,desktop,db,clock=Date.now}={}){
 if(!sessions||!desktop||!db||desktop.kind!=='desktop'||desktop.profile?.domain!==DESKTOP_DOMAIN)throw new TypeError('Desktop dependencies required');
 const webAuth=createDeviceSessionAuth({sessions}),dskAuth=createDeviceSessionAuth({sessions,desktop:true});
 return {async fetch(request,{clientAddress}={}){
  const url=new URL(request.url),p=url.pathname;
  if(url.origin!==API||!p.startsWith('/auth/desktop/'))return fail(404,'not_found');
  const begin=p==='/auth/desktop/begin',token=['/auth/desktop/exchange','/auth/desktop/challenge','/auth/desktop/renew','/auth/desktop/logout'].includes(p);
  if(!begin&&!token)return fail(404,'not_found');
  if(url.search)return fail(400,'invalid_request',begin?cors:{});
  if(typeof clientAddress!=='string'||!clientAddress||clientAddress.length>128)return fail(503,'unavailable');
  if(begin){
   // Only the web app may call it; no preflight is answered here beyond the app's own CORS.
   if(request.headers.get('origin')!==APP)return fail(403,'forbidden');
   if(request.method!=='POST')return fail(405,'method_not_allowed',cors);
   if(!(await takeRateLimit(db,'dsk:begin:'+clientAddress,{now:clock(),limit:30})).allowed)return fail(429,'rate_limited',cors);
   const user=await webAuth.authenticate(request);if(!user)return fail(401,'unauthorized',cors);
   if(!(await takeRateLimit(db,'dsk:begin:owner:'+user.ownerId,{now:clock(),limit:10})).allowed)return fail(429,'rate_limited',cors);
   const d=await body(request,['challenge,confirm,redirect_uri,state']);
   // confirm must be the literal true sent by the confirmation click handler; a page load can never produce it from a URL.
   if(!d||d.confirm!==true||!OPAQUE.test(d.challenge)||!OPAQUE.test(d.state)||!desktopRedirect(d.redirect_uri))return fail(400,'invalid_request',cors);
   const grant=await desktop.mint({sourceDeviceId:user.deviceId,challenge:d.challenge,redirectUri:d.redirect_uri});
   if(!grant)return fail(409,'restart',cors);
   const target=new URL(d.redirect_uri);target.search=new URLSearchParams({code:grant.code,state:d.state}).toString();
   return json({redirect:target.href,expires_at:grant.expiresAt},200,{...nostore,...cors});
  }
  // token routes: no cookie is read, no CORS headers are ever returned; Origin must be ABSENT.
  if(request.method!=='POST')return fail(405,'method_not_allowed');
  if(!dskAuth.originAllowed(request))return fail(403,'forbidden');
  if(!(await takeRateLimit(db,'dsk:'+p+':'+clientAddress,{now:clock(),limit:30})).allowed)return fail(429,'rate_limited');
  if(p==='/auth/desktop/exchange'){
   const d=await body(request,['code,redirect_uri,renewal_key,verifier','code,platform,redirect_uri,renewal_key,verifier']);
   if(!d||!desktopRedirect(d.redirect_uri)||typeof d.renewal_key!=='string'||d.renewal_key.length>512||!await importRenewalKey(d.renewal_key))return fail(400,'invalid_request');
   // The platform report is optional (older clients send none). A malformed one is refused before the code is spent.
   const platform=parsePlatform(d.platform,{kind:'desktop'});if(platform===null)return fail(400,'invalid_request');
   const r=await desktop.exchange({code:d.code,verifier:d.verifier,redirectUri:d.redirect_uri,renewalKey:d.renewal_key,platform});
   return r?(r.outcome==='existing'?json({device_id:r.deviceId,outcome:'existing',grant_state:r.grantState,...(r.enrollGrant?{enroll_grant:r.enrollGrant,enroll_grant_expires_at:r.enrollGrantExpiresAt}:{})},200,nostore):json({device_id:r.deviceId,access:r.access,access_expires_at:r.accessExpiresAt,grant_state:r.grantState,...(r.enrollGrant?{enroll_grant:r.enrollGrant,enroll_grant_expires_at:r.enrollGrantExpiresAt}:{})},200,nostore)):fail(401,'invalid_grant');
  }
  if(p==='/auth/desktop/challenge'){
   const d=await body(request,['device_id,purpose']);if(!d||typeof d.device_id!=='string'||d.device_id.length>64)return fail(400,'invalid_request');
   if(!(await takeRateLimit(db,'dsk:challenge:'+d.device_id,{now:clock(),limit:20})).allowed)return fail(429,'rate_limited');
   const c=await desktop.challenge({deviceId:d.device_id,purpose:d.purpose});return json({device_id:c.deviceId,nonce:c.nonce,expires_at:c.expiresAt},200,nostore);
  }
  if(p==='/auth/desktop/logout'&&request.headers.has('authorization')){
   const t=bearerToken(request.headers.get('authorization')),a=t&&await sessions.authenticate(t);
   if(!a||a.clientKind!=='desktop'||(await request.text())!=='')return fail(401,'invalid_grant');
   return (await desktop.logoutAccess({deviceId:a.deviceId}))?new Response(null,{status:204,headers:nostore}):fail(401,'invalid_grant');
  }
  const d=await body(request,['device_id,expires_at,nonce,signature']);if(!d||typeof d.device_id!=='string'||d.device_id.length>64)return fail(400,'invalid_request');
  if(!(await takeRateLimit(db,'dsk:device:'+d.device_id,{now:clock(),limit:20})).allowed)return fail(429,'rate_limited');
  const args={deviceId:d.device_id,nonce:d.nonce,expiresAt:d.expires_at,signature:d.signature};
  if(p==='/auth/desktop/logout')return (await desktop.logout(args))?new Response(null,{status:204,headers:nostore}):fail(401,'invalid_grant');
  const r=await desktop.renew(args);
  return r.status==='renewed'?json({access:r.access,access_expires_at:r.accessExpiresAt},200,nostore):fail(401,'invalid_grant');
 }};
}
