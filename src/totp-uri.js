// Pure, internal provisioning parser. No enrollment, storage, source assignment,
// sharing or logging. Format: Google Authenticator Key URI Format wiki.
import {decodeBase32} from './totp.js';
const fail=()=>{throw new TypeError('Invalid or unsupported TOTP provisioning URI');};
// The parameters the key URI format defines. Anything else in a link is a vendor extension.
const STANDARD_PARAMS=new Set(['secret','issuer','algorithm','digits','period']);
function decode(v){try{if(/%(?![0-9a-f]{2})/i.test(v))return fail();return decodeURIComponent(v);}catch{return fail();}}
// One guard for issuer and account, matching the app's own label rule (lib/offline_totp/google_migration.dart):
// C0/C1 controls, soft hyphen, Arabic letter mark, Mongolian vowel separator, zero-width and bidi
// marks, line and paragraph separators, bidi embeddings/overrides/isolates, word joiner and the
// other invisible format characters, BOM, the interlinear annotation set, and the label colon.
// A label is something a person reads and types back, so characters that render as nothing - or as
// something different - are refused rather than silently carried into an account name.
function label(v){if(!v||v.length>254||v!==v.trim()||/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb:]/u.test(v))return fail();return v;}
class ProvisionedTotp {
 #bytes;
 constructor({issuer,accountName,algorithm,digits,period,bytes}){Object.assign(this,{issuer,accountName,algorithm,digits,period});this.#bytes=bytes;Object.freeze(this);}
 secretBytes(){return this.#bytes.slice();}
 toString(){return 'ProvisionedTotp(redacted)';}
 toJSON(){return {type:'ProvisionedTotp',redacted:true};}
}
export function parseTotpUri(input){
 try{
  if(typeof input!=='string'||input.length>2048||/[\s\u0000-\u001f\u007f]/u.test(input)||!input.startsWith('otpauth://totp/'))return fail();
  const match=/^otpauth:\/\/totp\/([^/?#]+)\?([^#]+)$/.exec(input);if(!match)return fail();
  const parts=decode(match[1]).split(':');if(parts.length>2)return fail();
  const accountName=label(parts.at(-1).replace(/^ +/,'')),prefix=parts.length===2?label(parts[0]):null;
  // A parameter the format does not define is ignored rather than fatal: sites and apps add their own
  // (an icon address, a colour, a lock flag) and the code they describe is still usable. A duplicate of a
  // parameter we do use stays malformed - two secrets or two periods are ambiguous, not merely extra.
  const params=new Map();for(const entry of match[2].split('&')){const i=entry.indexOf('=');if(i<1)return fail();const k=decode(entry.slice(0,i)),v=decode(entry.slice(i+1));
   // Counter-based codes are refused whatever the link claims and however the parameter is spelled:
   // case and percent-encoding do not turn it into a vendor extra. Checked on the decoded name, before
   // anything else, so `COUNTER=`, `%63ounter=` and an empty value all land here.
   if(k.toLowerCase()==='counter')return fail();
   if(!STANDARD_PARAMS.has(k))continue;
   if(params.has(k)||!v)return fail();params.set(k,v);}
  const secret=params.get('secret');if(!secret||secret.length>208||!/^[A-Z2-7]+$/i.test(secret))return fail();const bytes=decodeBase32(secret);if(bytes.length<10||bytes.length>128)return fail();
  const issuer=params.has('issuer')?label(params.get('issuer')):prefix;if(prefix&&issuer!==prefix)return fail();
  const alg=params.get('algorithm')??'SHA1',algorithm={SHA1:'SHA-1',SHA256:'SHA-256',SHA512:'SHA-512'}[alg];if(!algorithm)return fail();
  const d=params.get('digits')??'6';if(!['6','7','8','9','10'].includes(d))return fail();
  const p=params.get('period')??'30';if(!/^[1-9][0-9]{0,4}$/.test(p)||Number(p)>86400)return fail();
  return new ProvisionedTotp({issuer,accountName,algorithm,digits:Number(d),period:Number(p),bytes});
 }catch{return fail();}
}
