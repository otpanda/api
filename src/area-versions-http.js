import {json,takeRateLimit} from './sessions.js';
import {createDeviceSessionAuth} from './device-session-auth.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',PATH='/v1/manage/versions';
// The areas the app fetches separately and can therefore refetch on their own. Codes and unassigned are
// deliberately absent: they turn over every few seconds, so a version for them would report "changed" on
// every check and buy nothing (app#725).
export const AREA_NAMES=Object.freeze(['entries','organization','sources','account']);
// A GET carrying the versions the client holds, answered with the versions the server holds and which areas
// moved. Cheap on purpose: one row per area, no digest over the lists, so a resume or a reconnect can ask
// before it reads anything. An area the client has no version for is always "changed", so a fresh install
// and an upgraded client both refetch everything once without needing a seeded version row.
export function createAreaVersionsHttp({db,sessions,clock=Date.now,native=false}={}){
 const auth=createDeviceSessionAuth({sessions,native});
 return {async fetch(request){
  const u=new URL(request.url),origin=request.headers.get('origin'),android=origin===null;
  if(u.origin!==API||u.pathname!==PATH)return json({error:'not_found'},404);
  if(origin!==APP&&!(native&&android))return json({error:'forbidden'},403);
  const cors=android?{}:{'Access-Control-Allow-Origin':APP,Vary:'Origin'},reply=(v,s=200,h={})=>json(v,s,{'Cache-Control':'no-store',...cors,...h});
  if(request.method==='OPTIONS'&&!android){
   const h=(request.headers.get('access-control-request-headers')??'').toLowerCase().split(',').map(v=>v.trim()).filter(Boolean);
   return request.headers.get('access-control-request-method')==='GET'&&h.every(v=>['authorization'].includes(v))?new Response(null,{status:204,headers:{...cors,'Cache-Control':'no-store','Access-Control-Allow-Methods':'GET','Access-Control-Allow-Headers':'Authorization','Access-Control-Max-Age':'600'}}):reply({error:'forbidden'},403);
  }
  if(request.method!=='GET')return reply({error:'method_not_allowed'},405);
  // The held versions are read before auth only to reject a malformed request early; nothing about the
  // account is touched until the caller is authenticated.
  const held={};
  for(const area of AREA_NAMES){
   const raw=u.searchParams.get(area);
   if(raw===null)continue;
   if(!/^\d{1,10}$/.test(raw))return reply({error:'invalid_request'},400);
   held[area]=Number(raw);
  }
  for(const key of u.searchParams.keys())if(!AREA_NAMES.includes(key))return reply({error:'invalid_request'},400);
  const viewer=await auth.authenticate(request);if(!viewer)return reply({error:'unauthorized'},401);
  const rate=await takeRateLimit(db,'area-versions:'+viewer.ownerId,{now:clock(),limit:120});if(!rate.allowed)return reply({error:'rate_limited'},429,{'Retry-After':String(rate.retryAfter)});
  const rows=(await db.prepare('SELECT area,version FROM area_versions WHERE account_id=?1').bind(viewer.ownerId).all()).results??[];
  const versions={};for(const area of AREA_NAMES)versions[area]=0;
  for(const row of rows)if(Object.hasOwn(versions,row.area))versions[row.area]=row.version;
  const changed=AREA_NAMES.filter(area=>held[area]!==versions[area]);
  return reply({versions,changed});
 }};
}
