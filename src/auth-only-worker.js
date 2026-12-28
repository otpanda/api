// Initialize WebAuthn during isolate startup rather than its first request.
// Keep request CPU qualification and the separate startup check mandatory.
import '@simplewebauthn/server';
import {warmStartup} from './startup-warm.js';
import {contextCleanupStatus} from './context-config.js';
import {sharingManagementPaths} from './sharing-routes-http.js';
// Public auth-only deployment entry. Interactive screens belong to the app.
// Auth-only is deliberately smaller than the complete browser adapter.
import {deliverRecoveryNotifications,drainRecoveryCodeJobs,recoveryDeliveryHealth,recoveryDeliveryStatus,expireRecoveryCodeJobs} from './recovery-notifier.js';
import {deliverSeedSyncNotices,seedSyncNoticeHealth,SEED_SYNC_NOTICE_BATCH,SEED_SYNC_NOTICE_CRON} from './seed-sync-notices.js';
import {CodeCipher} from './code-cipher.js';
import {importBrowserKeyring} from './browser-keyring.js';
import {createRecoveryNotificationDelivery,createRecoveryMailDelivery} from './recovery-mail-transport.js';
import {createBrowserWorkerAdapter} from './browser-worker-adapter.js';
// The entry-management routes come from the handler's own list: a route served there but missing here
// is answered 404 before anything runs (api#262: entry/bin and entry/restore were unreachable in
// production while the handler and the edge both knew them).
import {ENTRY_MANAGE_PATHS} from './entry-manage-http.js';
import {resolveCloudflareDirectIngress} from './cloudflare-ingress.js';
import {cleanupIdentity} from './identity-cleanup.js';
import {drainSome,Budget,CRON_QUERY_MAX,CRON_DELIVERY_MAX,REALTIME_CRON} from './realtime-outbox.js';
import {purgeEntryBin,ENTRY_BIN_PURGE_CRON,ENTRY_BIN_PURGE_BATCH} from './entry-bin.js';
import {hubDeliver} from './realtime-hub.js';
export {RealtimeHub} from './realtime-hub.js';
import {realtimeConfiguration} from './browser-worker-adapter.js';
import {canonicalAccountEmail} from './account-identity.js';
import {json} from './sessions.js';
import {logRequest} from './request-log.js';
import {appFailure} from './silent-bridge.js';
import {createGmailCollectionHost,gmailDevEnabled} from './gmail-source-runtime.js';
await warmStartup();
const API='https://otpanda-api.abrahammurciano.workers.dev';
export const deployedRoutePaths=new Set([...['begin','scan','challenge','decide','status','answer','claim','pending','presentation','wait-ticket','wait','time','scan-approve'].map(p=>'/auth/phone-signin/'+p),...['begin','finish'].map(p=>'/v1/manage/local-lock/'+p),...sharingManagementPaths,'/v1/machine/code','/v1/machine/accounts',...['begin','exchange','challenge','renew','logout'].map(p=>'/auth/extension/'+p),...['begin','exchange','challenge','renew','logout'].map(p=>'/auth/desktop/'+p),...['enroll-begin','enroll-finish','enroll-status','adopt-begin','adopt-finish'].map(p=>'/auth/desktop/device-key/'+p),'/v1/manage/entry/domains',
 ...['request','verify','complete-code','complete-begin','complete-finish'].map(p=>'/auth/native/recovery/email/'+p),...['begin','finish'].map(p=>'/v1/manage/google/link/'+p),
 '/auth/native/exchange','/auth/native/challenge','/auth/native/renew','/auth/native/logout','/auth/native/google/begin','/auth/native/google/complete','/auth/native/passkey/begin','/auth/native/passkey/complete','/auth/native/google/continue/begin','/auth/native/google/continue/finish','/auth/native/google/verify/status','/auth/native/google/verify/complete','/auth/native/google/verify/wait-ticket','/auth/native/google/verify/passkey-begin','/auth/native/google/verify/passkey-finish','/auth/native/google/verify/wait','/auth/native/approve','/app-return','/.well-known/assetlinks.json','/v1/manage/totp','/v1/manage/totp/begin',...['batch-begin','batch-finish','batch-outcome','batch-recover','export-begin','export-finish','export-list'].map(p=>'/v1/manage/totp/'+p),...['context','list','stepup-begin','enroll-begin','enroll-finish','enroll-grant-begin','link-grant','snapshot-begin','snapshot-finish','batch-begin','batch-finish','status-begin','status-finish','revoke-begin','revoke-finish','ready-begin','ready-finish','report-disabled'].map(p=>'/v1/manage/seed-sync/'+p),'/v1/manage/totp-code','/v1/manage/totp-codes',...['enroll-begin','enroll-finish','enroll-status','adopt-begin','adopt-finish','add-request','add-begin','add-finish'].map(p=>'/v1/manage/device-key/'+p),...['passkey/add/approval-request','passkey/add/approval-authorize','approval/status','approval/approve-begin','approval/approve-finish'].map(p=>'/v1/manage/'+p),...['status','begin','finish','request-change','approve-begin','approve-change','consume-change','cancel-request'].map(p=>'/v1/manage/recovery/'+p),...['request','verify','complete-code','complete-begin','complete-finish'].map(p=>'/auth/recovery/email/'+p),...['verify-begin','verify-finish','register-begin','register-finish'].map(p=>'/v1/manage/passkey/add/'+p),...['status','begin','verify','complete','wait-ticket','wait'].map(p=>'/auth/google/protection/'+p),...['status','begin','finish','approve','deny','request-change','approve-change','consume-change'].map(p=>'/v1/manage/security/'+p),...['email','begin','verify','complete'].map(p=>'/auth/google/continue/'+p),'/auth/google/start','/auth/google/link/start','/v1/manage/google/link/ticket','/auth/callback',
 '/auth/signup/app','/auth/signup/start','/auth/signup/email','/auth/signup/begin','/auth/signup/verify','/auth/native/signup/email','/auth/native/signup/begin','/auth/native/signup/finish',
 '/auth/login/start','/auth/login/verify','/auth/login/complete',
 ...['begin','finish','status'].map(p=>'/v1/manage/rule-intent/'+p),'/v1/manage/rules/capabilities','/v1/manage/entry/rules','/v1/manage/entry/rule','/v1/manage/entry/rule/delete','/v1/manage/entry/sources','/v1/manage/unassigned-context',
 ...['begin','finish','status'].map(p=>'/v1/manage/assignment/'+p),...ENTRY_MANAGE_PATHS,
 '/v1/manage/workspace/bootstrap','/v1/manage/workspace/metadata','/auth/restore','/auth/exchange','/auth/renew','/auth/phone-session/logout','/auth/device/logout','/v1/manage/entries','/v1/manage/active-codes','/v1/manage/unassigned','/v1/manage/sources','/v1/manage/versions','/v1/manage/session','/v1/manage/account','/v1/manage/organization','/v1/manage/organization-copy','/v1/manage/passkey/rename','/v1/manage/session/describe','/v1/manage/first-passkey/begin','/v1/manage/first-passkey/finish',
]);
// Dev-mailbox Gmail source. Mounted only while GMAIL_DEV_COLLECTION has its one exact value; otherwise these paths stay 404 as before.
const gmailPaths=new Set(['/v1/manage/gmail-source','/v1/manage/gmail-source/begin','/v1/manage/gmail-source/status','/sources/gmail/oauth/callback','/sources/gmail/push']);
const realtimePaths=new Set(['/auth/realtime/ticket','/auth/realtime']),extensionRealtimePaths=new Set(['/auth/extension/realtime/ticket','/auth/extension/realtime']);
export function createAuthOnlyWorker({fetchImpl=(...args)=>globalThis.fetch(...args),clock=Date.now}={}) {
 let owner,mode,configured=false,invalid=false;
 const signupAllowed=email=>!invalid&&configured&&(mode==='public'||email===owner);
 const configure=env=>{
  const currentMode=env.AUTH_ONLY_SIGNUP_MODE??'owner';
  let current;
  if(currentMode==='owner'){try{current=canonicalAccountEmail(env.AUTH_ONLY_SIGNUP_EMAIL);}catch{invalid=true;}}
  else if(currentMode==='public'){if(env.AUTH_ONLY_SIGNUP_EMAIL!==undefined)invalid=true;}
  else invalid=true;
  if((currentMode==='owner'&&!current)||(configured&&(currentMode!==mode||current!==owner)))invalid=true;
  if(invalid)return false;
  if(!configured){owner=current;mode=currentMode;configured=true;}
  return true;
 };
  const gmail=createGmailCollectionHost({fetchImpl,clock,resolveTrustedIngress:resolveCloudflareDirectIngress});
 const browser=createBrowserWorkerAdapter({resolveTrustedIngress:resolveCloudflareDirectIngress,fetchImpl,clock,signupAllowed});
 const worker={
  fetch(request,env,ctx){return logRequest(request,()=>route(request,env,ctx));},
  async scheduled(event,env,ctx){return schedule(event,env,ctx);},
 };
 return worker;
 async function route(request,env,ctx) {
   const url=new URL(request.url);
   if(url.origin!==API)return json({error:'not_found'},404);
   // Stage must be deliberate; no flag value can widen the route list.
   if(env?.DEPLOYMENT_STAGE!=='auth-only')return json({error:'setup_required'},503);
   if(url.pathname==='/health'&&['GET','HEAD'].includes(request.method))return json({service:'otpanda-api',status:'auth-only',authentication:'staged',codes:'authenticated-received-and-totp',totp:'passkey-enrollment-code-only-read',sources:'authenticated-read-only',recovery:'email-escape-opt-in',enrolledClientApproval:'unavailable'},200);
   if(url.pathname==='/ready'&&request.method==='GET') {
    try {
     if(!env.DB?.prepare || !['SIGNUP_ADDRESS_LIMIT','SIGNUP_GLOBAL_LIMIT','SIGNUP_VERIFY_ADDRESS_LIMIT','SIGNUP_VERIFY_GLOBAL_LIMIT','IDENTITY_ADDRESS_LIMIT','IDENTITY_AUTH_GLOBAL_LIMIT','IDENTITY_READ_GLOBAL_LIMIT'].every(k=>typeof env[k]?.limit==='function'))throw Error();
     if(!configure(env))throw Error();
     if(typeof env.BREVO_API_KEY!=='string'||!env.BREVO_API_KEY||env.BREVO_SENDER_EMAIL!=='otpanda.app@gmail.com'||env.BREVO_REPLY_TO_EMAIL!=='otpanda.app@gmail.com')throw Error();
     await env.DB.prepare('SELECT c.challenge_id FROM auth_challenges c LEFT JOIN device_sessions d ON d.owner_id=c.owner_id LEFT JOIN signup_mail_bindings s ON s.proof_id=c.challenge_id WHERE 0').all();
     const recoveryDelivery=await recoveryDeliveryStatus({db:env.DB,clock});
     return json({service:'otpanda-api',stage:'auth-only',database:'available',recoveryDelivery,edgeBindings:'configured',mail:'configured-not-delivery-proof',application:'staged',context:await contextCleanupStatus({db:env.DB,env,clock})},200);
    }catch{return json({error:'unavailable'},503);}
   }
   if(gmailPaths.has(url.pathname)&&gmailDevEnabled(env))return gmail.fetch(request,env);
   if(!deployedRoutePaths.has(url.pathname)&&!((realtimePaths.has(url.pathname)&&realtimeConfiguration(env))||(extensionRealtimePaths.has(url.pathname)&&realtimeConfiguration(env)?.extension)))return json({error:'not_found'},404);
   // Public registration requires an explicit mode with no owner binding.
   // Existing isolates latch policy and refuse runtime scope changes.
   if(url.pathname.startsWith('/auth/signup/')&&request.method!=='OPTIONS') {
    if(!configure(env))return json({error:'setup_required'},503);
   }
   if(['/auth/signup/start','/auth/signup/email','/auth/signup/begin'].includes(url.pathname))return new Response(null,{status:303,headers:{Location:'https://otpanda.github.io/app/','Cache-Control':'no-store'}});
   const result=await browser.fetch(request,env,ctx);
   // Top-level GET failures return to the app. API/fetch and POST denials keep
   // their status, so this changes presentation, never authentication decisions.
   if(request.method==='GET'&&['/auth/restore','/auth/device/logout','/auth/login/start','/auth/login/complete','/auth/signup/app'].includes(url.pathname)&&result.status>=400)return appFailure(url.searchParams.get('state')??'',url.pathname==='/auth/device/logout'?'logout-incomplete':'restart');
   return result;
 }
  async function schedule(event,env,ctx) {
   if(env?.DEPLOYMENT_STAGE!=='auth-only'||!env.DB?.prepare)return;
   if(event?.cron===ENTRY_BIN_PURGE_CRON){
    // A separate invocation with its own 50 query allowance: the hourly purge of
    // expired Recently deleted rows (and their snapshots, which hold TOTP
    // envelopes and shares) must not compete with realtime or the notice mail.
    const work=(async()=>{
     try{await purgeEntryBin({db:env.DB,now:clock(),limit:ENTRY_BIN_PURGE_BATCH});}
     catch{console.warn('entry-bin-purge-failed');}
    })();
    if(ctx?.waitUntil)ctx.waitUntil(work);else await work;
    return;
   }
   if(event?.cron===SEED_SYNC_NOTICE_CRON){
    // A separate invocation; at most 5 mail submissions and 19 D1 queries.
    // Log aggregate failures only. Never include recipient, key, or payload.
    const work=(async()=>{
     try{
      const deliver=createRecoveryNotificationDelivery({apiKey:env.BREVO_API_KEY,senderEmail:env.BREVO_SENDER_EMAIL,replyToEmail:env.BREVO_REPLY_TO_EMAIL,fetchImpl});
      await deliverSeedSyncNotices({db:env.DB,clock,deliver,limit:SEED_SYNC_NOTICE_BATCH});
     }catch{console.warn('seed-sync-notice-scheduler-failed');}
     try{
      const health=await seedSyncNoticeHealth({db:env.DB,clock});
      if(health.alert)console.warn('seed-sync-notice-attention',JSON.stringify(health));
     }catch{console.warn('seed-sync-notice-health-failed');}
    })();
    if(ctx?.waitUntil)ctx.waitUntil(work);else await work;
    return;
   }
   // Realtime delivery runs in its OWN cron invocation (its own 50 query allowance), never next to the identity cleanup.
   if(event?.cron===REALTIME_CRON){
    // Per-category worst case: D1 <= 20 (drain) + 25 (Gmail) = 45 of 50; Google fetch <= 25; Durable Object <= 25. Not "45 combined": 70 operations in total. CPU is unproven.
    const jobs=[];
    if(env.REALTIME_HUB)jobs.push(drainSome({db:env.DB,deliver:hubDeliver(env.REALTIME_HUB),clock,budget:new Budget(CRON_QUERY_MAX),sends:new Budget(CRON_DELIVERY_MAX)}).catch(()=>{}));
    if(gmailDevEnabled(env))jobs.push(gmail.scheduled(event,env).catch(()=>{}));
    if(!jobs.length)return;
    const all=Promise.all(jobs);if(ctx?.waitUntil)ctx.waitUntil(all);else await all;return;
   }
   // Classify lapsed jobs as expired failures BEFORE cleanup can delete them,
   // then log counts only (no ids, addresses or codes) when anything is dead.
   const work=(async()=>{await expireRecoveryCodeJobs({db:env.DB,clock}).catch(()=>{});const h=await recoveryDeliveryHealth({db:env.DB,clock}).catch(()=>undefined);if(h&&(h.deadNotifications||h.deadCodeJobs))console.warn('recovery-delivery-attention',JSON.stringify(h));return Promise.all([cleanupIdentity({db:env.DB,clock,limit:100}),env.BREVO_API_KEY?deliverRecoveryNotifications({db:env.DB,clock,deliver:createRecoveryNotificationDelivery({apiKey:env.BREVO_API_KEY,senderEmail:env.BREVO_SENDER_EMAIL,replyToEmail:env.BREVO_REPLY_TO_EMAIL}),limit:10}):undefined,env.BREVO_API_KEY?(async()=>{try{await drainRecoveryCodeJobs({db:env.DB,clock,cipher:new CodeCipher(await importBrowserKeyring(env)),deliver:createRecoveryMailDelivery({apiKey:env.BREVO_API_KEY,senderEmail:env.BREVO_SENDER_EMAIL,replyToEmail:env.BREVO_REPLY_TO_EMAIL}),limit:10});}catch{}})():undefined]);})();
   if(ctx?.waitUntil)ctx.waitUntil(work);else await work;
 }
}
export default createAuthOnlyWorker();
