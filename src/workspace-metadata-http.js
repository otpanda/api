import {json,takeRateLimit} from './sessions.js';
import {createDeviceSessionAuth} from './device-session-auth.js';
const API='https://otpanda-api.abrahammurciano.workers.dev',APP='https://otpanda.github.io',cors={'Access-Control-Allow-Origin':APP,Vary:'Origin'};
const PATHS=new Set(['/v1/manage/workspace/metadata','/v1/manage/workspace/bootstrap']);
// Unmounted adapter. Authenticated workspace metadata sync: one offline edit
// per POST, authenticated bootstrap per GET. The viewer identity comes only
// from a validated web or android device session, never from the body. Error
// codes are exact and stable for the client classifier: 401 session_required,
// 403 scope_revoked, 404 incarnation_changed, 400 invalid_edit, 409
// inconsistent_operation, 422 tag_missing, 413 workspace_snapshot_too_large
// (bounded bootstrap overflow: bound entries|winners|bytes, never truncated).
// Transient statuses keep their usual meaning (429 rate_limited, 413
// request_too_large for the ingress body cap).
export function createWorkspaceMetadataHttp({db,sessions,store,clock=Date.now,native=false}={}){
 const auth=createDeviceSessionAuth({sessions,native});
 return {async fetch(request){
  const url=new URL(request.url);
  if(url.origin!==API||!PATHS.has(url.pathname))return json({error:'not_found'},404);
  const android=request.headers.get('origin')===null;
  if(android?!native:request.headers.get('origin')!==APP)return json({error:'forbidden'},403);
  const reply=(body,status=200,headers={})=>json(body,status,android?{'Cache-Control':'no-store',...headers}:{...cors,...headers});
  const post=url.pathname.endsWith('/metadata');
  // The bootstrap GET takes at most one query parameter: the revision the
  // caller already holds. An equal revision is answered with `unchanged` and no
  // list, so a client checking on resume and reconnect transfers nothing when
  // it is current (app#725). Anything else in the query is still refused.
  const since=url.searchParams.get('revision');
  if(url.search&&(post||url.searchParams.size!==1||since===null||!/^[A-Za-z0-9_-]{43}$/.test(since)))return reply({error:'invalid_request'},400);
  const methods=post?['POST']:['GET'];
  if(request.method==='OPTIONS'&&!android){
   const headers=(request.headers.get('access-control-request-headers')??'').toLowerCase().split(',').map(v=>v.trim()).filter(Boolean);
   return methods.includes(request.headers.get('access-control-request-method'))&&headers.every(v=>['authorization','content-type'].includes(v))?new Response(null,{status:204,headers:{...cors,'Cache-Control':'no-store','Access-Control-Allow-Methods':methods.join(', '),'Access-Control-Allow-Headers':'Authorization, Content-Type','Access-Control-Max-Age':'600'}}):reply({error:'forbidden'},403);
  }
  if(!methods.includes(request.method))return reply({error:'method_not_allowed'},405);
  const viewer=await auth.authenticate(request);if(!viewer)return reply({error:'session_required'},401);
  const rate=await takeRateLimit(db,'workspace-metadata:'+viewer.ownerId,{now:clock(),limit:60});if(!rate.allowed)return reply({error:'rate_limited'},429,{'Retry-After':String(rate.retryAfter)});
  if(!post){
   const current=await auth.authenticate(request);if(!current||current.ownerId!==viewer.ownerId||current.deviceId!==viewer.deviceId||current.generation!==viewer.generation)return reply({error:'session_required'},401);
   const result=await store.bootstrap(viewer.ownerId,since===null?{}:{since});
   return result.ok===false?reply({error:result.error,bound:result.bound,limit:result.limit},result.status):reply(result);
  }
  const ct=request.headers.get('content-type')??'';
  if((android?ct!=='application/json':ct.split(';')[0].trim()!=='application/json')||!request.body)return reply({error:'invalid_request'},400);
  const reader=request.body.getReader(),parts=[];let size=0;
  try{for(;;){const p=await reader.read();if(p.done)break;size+=p.value.byteLength;if(size>4096){await reader.cancel();return reply({error:'request_too_large'},413);}parts.push(p.value);}}catch{return reply({error:'invalid_request'},400);}
  let body;try{const bytes=new Uint8Array(size);let i=0;for(const p of parts){bytes.set(p,i);i+=p.byteLength;}body=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}catch{return reply({error:'invalid_request'},400);}
  if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==1)return reply({error:'invalid_edit'},400);
  const kind=Object.keys(body)[0];
  if(!['edits','tagEdits'].includes(kind)||!Array.isArray(body[kind])||body[kind].length!==1)return reply({error:'invalid_edit'},400);
  const current=await auth.authenticate(request);if(!current||current.ownerId!==viewer.ownerId||current.deviceId!==viewer.deviceId||current.generation!==viewer.generation)return reply({error:'session_required'},401);
  try{
   const result=kind==='tagEdits'?await store.applyTagDefinition(viewer.ownerId,body.tagEdits[0],current):await store.applyEdit(viewer.ownerId,body.edits[0],current);
   if(!result.ok)return reply({error:result.error,...(result.serverTime===undefined?{}:{serverTime:result.serverTime})},result.status);
   const after=await auth.authenticate(request);if(!after||after.ownerId!==viewer.ownerId||after.deviceId!==viewer.deviceId||after.generation!==viewer.generation)return reply({error:'session_required'},401);
   return kind==='tagEdits'?reply({tagWinners:[result.winner]}):reply({winners:[result.winner]});
  }catch(error){if(error instanceof TypeError||error instanceof SyntaxError)return reply({error:'invalid_edit'},400);throw error;}
 }};
}
