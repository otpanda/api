import {sharingManagementPaths} from './sharing-routes-http.js';
// Inactive pre-D1 guard. Approximate provider limits reduce D1 write
// amplification; they are not authentication or strict financial/global caps.
import{canonicalClientAddress}from'./client-address.js';
import{hashText,json,securityHeaders}from'./sessions.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io';
const methods=new Map([...['begin','scan','challenge','decide','status','answer','claim','pending','presentation','time','scan-approve'].map(p=>['/auth/phone-signin/'+p,['POST']]),['/auth/phone-signin/wait-ticket',['POST']],['/auth/phone-signin/wait',['GET']],...sharingManagementPaths.map(p=>[p,['POST']]),['/v1/machine/code',['GET']],['/v1/machine/accounts',['GET']],...['begin','exchange','challenge','renew','logout'].map(p=>['/auth/extension/'+p,['POST']]),...['begin','exchange','challenge','renew','logout'].map(p=>['/auth/desktop/'+p,['POST']]),...['enroll-begin','enroll-finish','enroll-status','adopt-begin','adopt-finish'].map(p=>['/auth/desktop/device-key/'+p,['POST']]),['/v1/manage/entry/domains',['GET','POST']],...['exchange','challenge','renew','logout','google/begin','google/complete','passkey/begin','passkey/complete','google/continue/begin','google/continue/finish'].map(p=>['/auth/native/'+p,['POST']]),...['status','complete','wait-ticket','passkey-begin','passkey-finish'].map(p=>['/auth/native/google/verify/'+p,['POST']]),['/auth/native/google/verify/wait',['GET']],['/auth/native/approve',['GET','POST']],['/app-return',['GET']],['/.well-known/assetlinks.json',['GET']],['/v1/manage/totp',['POST']],['/v1/manage/totp/begin',['POST']],...['batch-begin','batch-finish','batch-outcome','batch-recover','export-begin','export-finish','export-list'].map(p=>['/v1/manage/totp/'+p,['POST']]),...['context','list','stepup-begin','enroll-begin','enroll-finish','enroll-grant-begin','link-grant','snapshot-begin','snapshot-finish','batch-begin','batch-finish','status-begin','status-finish','revoke-begin','revoke-finish','ready-begin','ready-finish','report-disabled'].map(p=>['/v1/manage/seed-sync/'+p,['POST']]),...['begin','finish'].map(p=>['/v1/manage/local-lock/'+p,['POST']]),['/v1/manage/totp-code',['GET']],['/v1/manage/totp-codes',['GET']],...['status','begin','verify','wait-ticket'].map(p=>['/auth/google/protection/'+p,['POST']]),['/auth/google/protection/wait',['GET']],['/auth/google/protection/complete',['GET','POST']],... ['begin','finish','approve','deny','request-change','approve-change','consume-change'].map(p=>['/v1/manage/security/'+p,['POST']]),['/v1/manage/security/status',['GET']],...['email','begin','verify'].map(p=>['/auth/google/continue/'+p,['POST']]),['/auth/google/continue/complete',['GET','POST']],['/auth/google/start',['GET']],['/auth/google/link/start',['GET']],['/v1/manage/google/link/ticket',['POST']],['/auth/callback',['GET']],
 ['/auth/login/start',['GET']],['/auth/login/verify',['POST']],['/auth/login/complete',['GET','POST']],['/auth/restore',['GET','POST']],['/auth/exchange',['POST']],['/auth/renew',['POST']],['/auth/phone-session/logout',['POST']],['/auth/device/logout',['GET','POST']],
 ...['begin','finish'].map(p=>['/v1/manage/first-passkey/'+p,['POST']]),
 ...['verify-begin','verify-finish','register-begin','register-finish'].map(p=>['/v1/manage/passkey/add/'+p,['POST']]),['/v1/manage/passkey/rename',['POST']],['/v1/manage/session/describe',['POST']],
 ...['request','verify','complete-code','complete-begin','complete-finish'].map(p=>['/auth/recovery/email/'+p,['POST']]),...['request','verify','complete-code','complete-begin','complete-finish'].map(p=>['/auth/native/recovery/email/'+p,['POST']]),...['begin','finish'].map(p=>['/v1/manage/google/link/'+p,['POST']]),['/v1/manage/recovery/status',['GET']],...['begin','finish','request-change','approve-begin','approve-change','consume-change','cancel-request'].map(p=>['/v1/manage/recovery/'+p,['POST']]),
 ...['begin','finish','status'].map(p=>['/v1/manage/assignment/'+p,['POST']]),...['begin','finish','status'].map(p=>['/v1/manage/rule-intent/'+p,['POST']]),...['rename','account','delete','remove','restore','bin'].map(p=>['/v1/manage/entry/'+p,['POST']]),['/v1/manage/entry/sources',['GET']],['/v1/manage/rules/capabilities',['GET']],['/v1/manage/entry/rules',['GET']],['/v1/manage/entry/rule',['POST']],['/v1/manage/entry/rule/delete',['POST']],
 ...['enroll-begin','enroll-finish','enroll-status','adopt-begin','adopt-finish','add-request','add-begin','add-finish'].map(p=>['/v1/manage/device-key/'+p,['POST']]),
 ...['passkey/add/approval-request','passkey/add/approval-authorize','approval/status','approval/approve-begin','approval/approve-finish'].map(p=>['/v1/manage/'+p,['POST']]),
 ...['account','session','entries','active-codes','unassigned','unassigned-context','sources'].map(p=>['/v1/manage/'+p,['GET']]),['/v1/manage/versions',['GET']],['/v1/manage/organization',['GET','PUT']],['/v1/manage/organization-copy',['POST']],['/v1/manage/workspace/bootstrap',['GET']],['/v1/manage/workspace/metadata',['POST']]
]);
// Native Android routes: not browser CORS routes, JSON failures, never the Pages retry redirect.
const nativePath=p=>p.startsWith('/auth/native/')||p==='/app-return'||p==='/.well-known/assetlinks.json';
// Desktop session routes: JSON failures, own Origin rules (token routes require Origin absent), auth budget like native.
const desktopPath=p=>p.startsWith('/auth/desktop/');
// Exactly the /v1/manage routes the Android client calls. Realtime, batch codes, security, recovery, passkey, assignment and Google-link routes are NOT native.
const nativeManage=new Set([...sharingManagementPaths.map(p=>p.slice('/v1/manage/'.length)),'account','session','entries','active-codes','unassigned','unassigned-context','sources','organization','organization-copy','versions','workspace/bootstrap','workspace/metadata','totp-code','totp-codes','totp','totp/begin',...['batch-begin','batch-finish','batch-outcome','batch-recover','export-begin','export-finish','export-list'].map(p=>'totp/'+p),...['context','list','stepup-begin','enroll-begin','enroll-finish','enroll-grant-begin','link-grant','snapshot-begin','snapshot-finish','batch-begin','batch-finish','status-begin','status-finish','revoke-begin','revoke-finish','ready-begin','ready-finish','report-disabled'].map(p=>'seed-sync/'+p),'local-lock/begin','local-lock/finish','session/describe','device-key/enroll-begin','device-key/enroll-finish','device-key/enroll-status','device-key/adopt-begin','device-key/adopt-finish','device-key/add-request','device-key/add-begin','device-key/add-finish','entry/sources','rules/capabilities','entry/rules','entry/rule','entry/rule/delete','rule-intent/begin','rule-intent/finish','rule-intent/status','entry/domains','entry/rename','entry/account','entry/delete','entry/remove','entry/restore','entry/bin','approval/status','approval/approve-begin','approval/approve-finish','assignment/begin','assignment/finish','assignment/status','first-passkey/begin','first-passkey/finish','passkey/add/verify-begin','passkey/add/verify-finish','passkey/add/register-begin','passkey/add/register-finish','passkey/rename','recovery/status','recovery/begin','recovery/finish','recovery/request-change','recovery/consume-change','recovery/cancel-request','security/status','security/begin','security/finish','security/approve','security/deny','security/request-change','security/consume-change','google/link/ticket','google/link/begin','google/link/finish'].map(v=>'/v1/manage/'+v));
const phonePath=p=>p.startsWith('/auth/phone-signin/');
const corsPath=p=>phonePath(p)||p==='/auth/extension/begin'||p==='/auth/desktop/begin'||((p.startsWith('/auth/google/continue/')||p.startsWith('/auth/google/protection/'))&&!p.endsWith('/complete'))||p.startsWith('/auth/recovery/email/')||p==='/auth/login/verify'||p==='/auth/exchange'||p==='/auth/renew'||p==='/auth/phone-session/logout'||p.startsWith('/v1/');
const headers=p=>({...securityHeaders,...(corsPath(p)?{'Access-Control-Allow-Origin':APP,'Access-Control-Expose-Headers':'Retry-After',Vary:'Origin'}:{})});
export const isIdentityPath=p=>methods.has(p);
// Exposed for the route-agreement test: every path the edge will route, and the methods it allows.
export const identityRouteMethods=methods;
const realtimeMethods=new Map([['/auth/realtime/ticket',['POST']],['/auth/realtime',['GET']],['/auth/extension/realtime/ticket',['POST']],['/auth/extension/realtime',['GET']]]);
// realtime (optional): {edgeAddress, edgeGlobal} are DEDICATED rate-limit bindings for ticket mint and upgrade. They never touch
// the shared auth pool or the read pool. Absent, the realtime paths do not exist (404) and nothing about the other routes changes.
export function createIdentityEdgeHost({initialize,resolveTrustedIngress,edgeAddress,edgeAuthGlobal,edgeReadGlobal,realtime,nativeApi=false,extensionApi=false,extensionOrigins=[]}={}){
 let identity;
  const realtimeFetch=async(request,ctx)=>{
  const url=new URL(request.url),p=url.pathname,allowed=realtimeMethods.get(p),ticket=p==='/auth/realtime/ticket',origin=request.headers.get('origin');
  // Extension realtime: fixed-kind paths, NO CORS headers and no preflight, only when extension auth AND its own dedicated limiter bindings exist.
  // Origin absent or exactly a configured extension origin; web/android origins and anything else are refused before any budget or D1 is touched.
  if(p.startsWith('/auth/extension/')){
   const eh={...securityHeaders},efail=(status,error='unavailable')=>json({error},status,{...eh,...([429,503].includes(status)?{'Retry-After':'30'}:{})}),X=realtime?.extension;
   if(url.origin!==API||url.search||extensionApi!==true||!X)return json({error:'not_found'},404);
   if(origin!==null&&!extensionOrigins.includes(origin))return efail(403,'forbidden');
   if(request.method==='OPTIONS')return efail(403,'forbidden');
   if(!allowed.includes(request.method))return efail(405,'method_not_allowed');
   try{
    if(typeof initialize!=='function'||typeof resolveTrustedIngress!=='function'||typeof X.edgeAddress?.limit!=='function'||typeof X.edgeGlobal?.limit!=='function')return efail(503);
    const address=canonicalClientAddress(await resolveTrustedIngress(request));if(!address)return efail(503);
    if((await X.edgeAddress.limit({key:await hashText('realtime-ext:'+address)}))?.success!==true)return efail(429,'busy');
    if((await X.edgeGlobal.limit({key:'otpanda-realtime-ext-v1'}))?.success!==true)return efail(429,'busy');
    identity??=Promise.resolve().then(initialize);
    return await(await identity).fetch(request,{waitUntil:typeof ctx?.waitUntil==='function'?q=>ctx.waitUntil(q):undefined});
   }catch{return efail(503);}
  }
  // Native Android realtime: only when native is enabled, only with NO Origin header, never for a preflight. A browser always sends Origin.
  const nativeRt=nativeApi===true&&origin===null&&request.method!=='OPTIONS';
  const h={...securityHeaders,...(origin===APP?{'Access-Control-Allow-Origin':APP,'Access-Control-Expose-Headers':'Retry-After'}:{}),Vary:'Origin'};
  const fail=(status,error='unavailable')=>json({error},status,{...h,...([429,503].includes(status)?{'Retry-After':'30'}:{})});
  if(url.origin!==API||url.search)return json({error:'not_found'},404);
  if(origin!==APP&&!nativeRt)return fail(403,'forbidden');
  // Preflight is pure: no env, resolver, limiter or D1.
  if(request.method==='OPTIONS'){
   const requested=(request.headers.get('access-control-request-headers')??'').toLowerCase().split(',').map(v=>v.trim()).filter(Boolean);
   return ticket&&request.headers.get('access-control-request-method')==='POST'&&requested.every(v=>v==='authorization')?new Response(null,{status:204,headers:{...h,'Access-Control-Allow-Methods':'POST','Access-Control-Allow-Headers':'authorization'}}):fail(403,'forbidden');
  }
  if(!allowed.includes(request.method))return fail(405,'method_not_allowed');
  try{
   const L=realtime;
   if(typeof initialize!=='function'||typeof resolveTrustedIngress!=='function'||typeof L.edgeAddress?.limit!=='function'||typeof L.edgeGlobal?.limit!=='function')return fail(503);
   const address=canonicalClientAddress(await resolveTrustedIngress(request));if(!address)return fail(503);
   if((await L.edgeAddress.limit({key:await hashText('realtime:'+address)}))?.success!==true)return fail(429,'busy');
   if((await L.edgeGlobal.limit({key:'otpanda-realtime-v1'}))?.success!==true)return fail(429,'busy');
   identity??=Promise.resolve().then(initialize);
   return await(await identity).fetch(request,{waitUntil:typeof ctx?.waitUntil==='function'?q=>ctx.waitUntil(q):undefined});
  }catch{return fail(503);}
  };
 return{async fetch(request,ctx){
  if(new URL(request.url).origin!==API)return json({error:'not_found'},404);
  if(['/v1/machine/code','/v1/machine/accounts'].includes(new URL(request.url).pathname)){
   const fail=(status,error)=>json({error},status,{...securityHeaders,...([429,503].includes(status)?{'Retry-After':'60'}:{})});
   if(request.headers.get('origin')!==null)return fail(403,'forbidden');
   if(request.method!=='GET')return fail(405,'method_not_allowed');
   try{const address=canonicalClientAddress(await resolveTrustedIngress(request));if(!address||typeof edgeAddress?.limit!=='function'||typeof edgeReadGlobal?.limit!=='function'||typeof initialize!=='function')return fail(503,'unavailable');
    if((await edgeAddress.limit({key:await hashText('identity:'+address)}))?.success!==true||(await edgeReadGlobal.limit({key:'otpanda-browser-reads-v1'}))?.success!==true)return fail(429,'busy');
    identity??=Promise.resolve().then(initialize);return await(await identity).fetch(request,ctx);
   }catch{return fail(503,'unavailable');}
  }
  const rt=realtime&&realtimeMethods.get(new URL(request.url).pathname);
  if(rt)return realtimeFetch(request,ctx);
  const url=new URL(request.url),p=url.pathname,allowed=methods.get(p),origin=request.headers.get('origin'),cors=corsPath(p);
  const fail=(status,error='unavailable')=>{const h={...(origin===APP?headers(p):securityHeaders),...([429,503].includes(status)?{'Retry-After':'60'}:{})};return cors||nativePath(p)||desktopPath(p)?json({error},status,h):new Response(null,{status:303,headers:{...h,Location:'https://otpanda.github.io/app/#auth=retry'}});};
  if(url.origin!==API||!allowed)return json({error:'not_found'},404);
  const extRead=extensionApi&&request.method==='GET'&&['/v1/manage/entries','/v1/manage/active-codes','/v1/manage/entry/domains','/v1/manage/totp-code'].includes(p)&&origin!==APP&&(origin===null||extensionOrigins.includes(origin));
  const ext=p.startsWith('/auth/extension/'),extBegin=p==='/auth/extension/begin';
  if(ext&&!extensionApi)return json({error:'not_found'},404);
  if((ext&&!extBegin)||extRead){
   if(!extRead&&request.method!=='POST')return json({error:'method_not_allowed'},405,securityHeaders);
   try{const address=canonicalClientAddress(await resolveTrustedIngress(request));if(!address||typeof edgeAddress?.limit!=='function'||typeof(extRead?edgeReadGlobal:edgeAuthGlobal)?.limit!=='function')return json({error:'unavailable'},503,{...securityHeaders,'Retry-After':'60'});
    if((await edgeAddress.limit({key:await hashText((extRead?'identity:':'extension:')+address)}))?.success!==true||(await(extRead?edgeReadGlobal:edgeAuthGlobal).limit({key:extRead?'otpanda-browser-reads-v1':'otpanda-extension-v1'}))?.success!==true)return json({error:'busy'},429,{...securityHeaders,'Retry-After':'60'});
    identity??=Promise.resolve().then(initialize);return await(await identity).fetch(request,ctx);
   }catch{return json({error:'unavailable'},503,{...securityHeaders,'Retry-After':'60'});}
  }
  if((p.startsWith('/v1/manage/assignment/')||p.startsWith('/v1/manage/rule-intent/'))&&url.search)return fail(400,'invalid_request');
  if(nativePath(p)&&nativeApi!==true)return json({error:'not_found'},404);
  // Seed-sync is Android bearer only: no Origin of any kind (no CORS, no preflight), and only when the native API is on.
  if(p.startsWith('/v1/manage/seed-sync/')||p.startsWith('/v1/manage/local-lock/')){if(nativeApi!==true)return json({error:'not_found'},404);if(origin!==null)return json({error:'forbidden'},403,securityHeaders);}
  // Native token routes carry NO Origin header (never a foreign one). Only when native is enabled, only the exact list above, never preflight.
  const nativeNoOrigin=nativeApi===true&&nativeManage.has(p)&&origin===null&&request.method!=='OPTIONS';
  if(cors&&origin!==APP&&!nativeNoOrigin&&!(phonePath(p)&&origin===null))return fail(403,'forbidden');
  // Preflight is pure: no env/key import, resolver, edge counters or D1.
  if(request.method==='OPTIONS'){
   const requested=(request.headers.get('access-control-request-headers')??'').toLowerCase().split(',').map(v=>v.trim()).filter(Boolean);
   const fields=p.startsWith('/v1/')?((sharingManagementPaths.includes(p)||p.startsWith('/v1/manage/totp')||p.startsWith('/v1/manage/seed-sync/')||p.startsWith('/v1/manage/workspace/')||p==='/v1/manage/google/link/ticket'||p.startsWith('/v1/manage/security/')||p.startsWith('/v1/manage/recovery/')||p.includes('organization')||p==='/v1/manage/passkey/rename'||p==='/v1/manage/session/describe'||p.startsWith('/v1/manage/assignment/')||p.startsWith('/v1/manage/entry/')||p.startsWith('/v1/manage/first-passkey/')||p.startsWith('/v1/manage/passkey/add/'))?(p.startsWith('/v1/manage/first-passkey/')||p.startsWith('/v1/manage/passkey/add/')?['authorization','content-type','x-otpanda-enrollment']:['authorization','content-type']):['authorization']):(p==='/auth/renew'||phonePath(p)||p==='/auth/extension/begin'||p==='/auth/desktop/begin'?['authorization','content-type']:(p.startsWith('/auth/google/continue/')||p.startsWith('/auth/google/protection/'))?['content-type','x-otpanda-continuation','x-otpanda-pending']:['content-type']);
   return cors&&allowed.includes(request.headers.get('access-control-request-method'))&&requested.every(v=>fields.includes(v))?new Response(null,{status:204,headers:{...headers(p),'Access-Control-Allow-Methods':allowed.join(', '),'Access-Control-Allow-Headers':fields.join(', ')}}):fail(403,'forbidden');
  }
  if(!allowed.includes(request.method))return fail(405,'method_not_allowed');
  if(!cors&&!nativePath(p)&&!desktopPath(p)&&request.method==='POST'&&origin!==API)return fail(403,'forbidden');// native and desktop routes enforce their own Origin rules
  try{
   // Mutation ceremonies share the tighter auth budget, not the read budget.
   const readBudget=!sharingManagementPaths.includes(p)&&(p==='/app-return'||p==='/.well-known/assetlinks.json'||p.startsWith('/v1/')&&!p.startsWith('/v1/manage/first-passkey/')&&!p.startsWith('/v1/manage/passkey/add/')&&!p.startsWith('/v1/manage/seed-sync/')&&!p.startsWith('/v1/manage/local-lock/')&&(!p.startsWith('/v1/manage/totp')||['/v1/manage/totp-code','/v1/manage/totp-codes'].includes(p))&&(!p.startsWith('/v1/manage/security/')||p.endsWith('/status'))&&(!p.startsWith('/v1/manage/recovery/')||p.endsWith('/status'))&&(!p.startsWith('/v1/manage/assignment/')||p.endsWith('/status')));
   const global=readBudget?edgeReadGlobal:edgeAuthGlobal;
   if(typeof initialize!=='function'||typeof resolveTrustedIngress!=='function'||typeof edgeAddress?.limit!=='function'||typeof global?.limit!=='function')return fail(503);
   const address=canonicalClientAddress(await resolveTrustedIngress(request));if(!address)return fail(503);
   if((await edgeAddress.limit({key:await hashText('identity:'+address)}))?.success!==true)return fail(429,'busy');
   if((await global.limit({key:readBudget?'otpanda-browser-reads-v1':'otpanda-browser-auth-v1'}))?.success!==true)return fail(429,'busy');
   // A failed initialization is cached, not retried on an attacker-controlled
   // schedule. Each failure is converted to a generic response here.
   identity??=Promise.resolve().then(initialize);
   return await(await identity).fetch(request,{waitUntil:typeof ctx?.waitUntil==='function'?p=>ctx.waitUntil(p):undefined});
  }catch{return fail(503);}
 }};
}
