import {hashText} from './sessions.js';
import {generateAccessToken,digestSecret,digestToHex} from './tokens.js';
import {base64urlEncode} from './tokens.js';
// Passkey sign-in that enrolls the phone's offline key in the same ceremony. The device key {installId,keyId,publicJwk} rides along with the
// passkey begin and complete requests; a digest of it is part of the passkey challenge binding, so the one passkey prompt the user already sees
// authorizes exactly this key, and swapping the key between begin and complete fails the ceremony. A successful sign-in leaves one grant for
// its own session. The grant (single use, 120 s) replaces the passkey step-up at seed-sync enroll-begin; the key still has to sign the
// server's challenge at enroll-finish.
export const GRANT_TTL=120_000;
const keyText=j=>JSON.stringify({kty:j.kty,crv:j.crv,x:j.x,y:j.y});
const installOk=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{22,64}$/.test(v);
const keyIdOk=v=>typeof v==='string'&&/^[0-9a-f]{32}$/.test(v);
// raw undefined -> undefined (no enrollment asked). Malformed -> null (the request is refused before any passkey work).
// The request carries only {secretHash}: the SHA-256 (base64url) of a random secret the app keeps in memory until it spends the grant.
const HASH=/^[A-Za-z0-9_-]{43}$/;
export async function parseEnroll(raw){
 if(raw===undefined)return undefined;
 if(!raw||typeof raw!=='object'||Array.isArray(raw)||Object.keys(raw).join(',')!=='secretHash'||typeof raw.secretHash!=='string'||!HASH.test(raw.secretHash))return null;
 return Object.freeze({secretHash:raw.secretHash,binding:await hashText(JSON.stringify(['seed-sync-signin-enroll-v2',raw.secretHash]))});
}
export async function secretHash(secret){return typeof secret==='string'&&HASH.test(secret)?base64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(secret)))):undefined;}
export const passkeyBinding=(renewalKey,enroll)=>'native-passkey-v1:'+renewalKey+(enroll?'|enroll:'+enroll.binding:'');
// Insert at the END of the session batch; it writes only if the session row (and so the passkey credential check) went in. -> {statement,token,expiresAt}
export async function grantStatement(db,{deviceId,ownerId,generation,credentialId,enroll,now}){
 const secret=generateAccessToken(),expiresAt=now+GRANT_TTL;
 const statement=db.prepare('INSERT INTO seed_sync_signin_grants(grant_id,secret_digest,device_id,owner_id,generation,credential_id,secret_hash,created_at,expires_at) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM device_sessions WHERE device_id=?3 AND owner_id=?4)').bind(secret.tokenId,digestToHex(await digestSecret(secret.secret)),deviceId,ownerId,generation,credentialId,enroll.secretHash,now,expiresAt);
 return {statement,token:secret.token,expiresAt};
}
