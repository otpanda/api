import {normalLabel} from './passkey-providers.js';
// The platform a client reports once, when it signs in. Display only: it is a self-declared claim, never used for authority.
// Closed browser and OS families; a free-text device name exists only for native apps (Build.MODEL / device name), never for web
// or extension sessions. The sign-in report is stored in the session creation batch. Android already locks its browser and OS;
// the legacy web describe route still accepts display updates during the compatibility rollout.
export const BROWSERS=['chrome','edge','firefox','safari','opera','samsung','other'],SYSTEMS=['android','windows','mac','ios','linux','chromeos','other'];
// A client that sends nothing (an older build) is recorded as unknown, and that record is immutable too.
export const UNKNOWN_PLATFORM=Object.freeze({browser:null,os:null,name:null});
// raw undefined -> UNKNOWN_PLATFORM. A malformed report -> null (the request is refused). kind is the session kind: 'android' | 'desktop' | 'extension' | 'web'.
export function parsePlatform(raw,{kind}={}){
 if(raw===undefined)return UNKNOWN_PLATFORM;
 if(!raw||typeof raw!=='object'||Array.isArray(raw))return null;
 const keys=Object.keys(raw).sort().join(',');
 if(keys!=='browser,name,os')return null;
 const {browser,os}=raw;
 if(browser!==null&&!BROWSERS.includes(browser))return null;
 if(os!==null&&!SYSTEMS.includes(os))return null;
 let name=null;
 if(raw.name!==null){
  if(typeof raw.name!=='string'||raw.name==='')return null;
  name=normalLabel(raw.name,60);if(name===undefined||name===null)return null;
 }
 const native=kind==='android'||kind==='desktop';
 if((native&&browser!==null)||(!native&&name!==null))return null;
 if(kind==='android'&&os!==null&&os!=='android')return null;
 return Object.freeze({browser,os,name});
}
// The session row gets an 'unknown' info row from a trigger (migration 0088), so no sign-in path can forget one. The report fills it in once,
// in the same batch that creates the session: it only touches a row that is still entirely unknown. Put it at the END of the batch so earlier result indices keep their meaning.
export const platformStatement=(db,deviceId,_ownerId,platform)=>db.prepare('UPDATE device_session_info SET browser=?2,os=?3,name=?4 WHERE device_id=?1 AND browser IS NULL AND os IS NULL AND name IS NULL').bind(deviceId,platform.browser,platform.os,platform.name);

// Sign-in paths whose session kind has no automatic 'unknown' row (web, desktop): the report creates the row when there is one to store.
// For an Android session the trigger row already exists, so the insert is ignored and the update above fills it. Same batch as the session.
export const platformStatements=(db,deviceId,platform)=>[
 ...(platform.browser===null&&platform.os===null&&platform.name===null?[]:[db.prepare('INSERT OR IGNORE INTO device_session_info(device_id,owner_id,browser,os,name) SELECT device_id,owner_id,?2,?3,?4 FROM device_sessions WHERE device_id=?1').bind(deviceId,platform.browser,platform.os,platform.name)]),
 platformStatement(db,deviceId,'',platform),
];
