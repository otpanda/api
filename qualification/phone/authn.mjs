// Synthetic passkey authenticator with an exportable key, so a seed step and a later driver step can share it.
import {createHash,createPrivateKey,createPublicKey,generateKeyPairSync,sign} from 'node:crypto';
import {isoCBOR} from '@simplewebauthn/server/helpers';
const hash=v=>createHash('sha256').update(v).digest();
export function newKey(){const {privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});return privateKey.export({format:'jwk'});}
export function authenticator(privateJwk,id){
 const privateKey=createPrivateKey({key:privateJwk,format:'jwk'}),jwk=createPublicKey(privateKey).export({format:'jwk'});
 const cose=Buffer.from(isoCBOR.encode(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]])));
 const credential={id,publicKey:cose};
 const assertion=({expected,counter,origin='https://otpanda.github.io',rp='otpanda.github.io'})=>{
  const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:expected,origin,crossOrigin:false})),count=Buffer.alloc(4);count.writeUInt32BE(counter);
  const auth=Buffer.concat([hash(rp),Buffer.from([5]),count]);
  const signature=sign('sha256',Buffer.concat([auth,hash(client)]),privateKey);
  return {id,rawId:id,type:'public-key',clientExtensionResults:{},response:{clientDataJSON:client.toString('base64url'),authenticatorData:auth.toString('base64url'),signature:signature.toString('base64url')}};
 };
 return {credential,assertion};
}
