// Startup warm-up for first-use costs measured on Workers Free (10 ms CPU per request).
// Run once per isolate at startup, awaited before the first request. Nothing here touches user
// data, the database or any secret: the WebAuthn assertion is signed by a key made only for
// this file, and the AES key below is a fixed throwaway value.
// A failure never blocks startup, but it is NOT silent: it is logged once and exposed through
// startupWarmStatus() so the deployed isolate can be checked.
import {verifyAuthenticationResponse} from '@simplewebauthn/server';
import {isoBase64URL} from '@simplewebauthn/server/helpers';
const V={
 "challenge": "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
 "publicKey": "pQECAyYgASFYIPqLOHeKEGVtBO_kKu4p16GQKtaq4k1RkMeYzLGFMQYrIlgg6GQU03rSWOVp0y4njQlg2j-mXxVjfrW0TnkrMCso3I0",
 "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRayIsIm9yaWdpbiI6Imh0dHBzOi8vb3RwYW5kYS5naXRodWIuaW8iLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
 "authenticatorData": "6YOnbrPu71hwopiMt3X1YjeFaeJe7eJyZuKWmBmcHc4FAAAAAQ",
 "signature": "MEQCIGntIt8aWpGKko84qq3cBC2L3BcmDRaxLAgsyQIP-pPTAiBPf6jOhj_7QJIWTqaH5GtMQUJR9whjdQqGQBHdLyzWxw"
};
const GX=[0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,0x63,0xa4,0x40,0xf2,0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96];
const GY=[0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,0x7c,0x0f,0x9e,0x16,0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5];
const status={webauthn:'pending',webcrypto:'pending'};
export const startupWarmStatus=()=>({...status});
// Library first-use: CBOR and ASN.1 schema setup plus lazy compilation (decide: 13 ms first, 7 ms later).
async function warmWebAuthn() {
  const r=await verifyAuthenticationResponse({
    response:{id:'warmup',rawId:'warmup',type:'public-key',clientExtensionResults:{},response:{clientDataJSON:V.clientDataJSON,authenticatorData:V.authenticatorData,signature:V.signature}},
    expectedChallenge:V.challenge,expectedOrigin:['https://otpanda.github.io'],expectedRPID:'otpanda.github.io',
    credential:{id:'warmup',publicKey:isoBase64URL.toBuffer(V.publicKey),counter:0},requireUserVerification:true});
  if(r.verified!==true)throw new Error('warm assertion not verified');
}
// WebCrypto first-use: AES-GCM key import, encrypt and decrypt (phone exchange seals its outcome), SHA-256, and a raw
// P-256 public key import (the exchange imports the renewal key this way). The key is the public P-256 generator point.
// Fixed iv: random values are not allowed at global scope, and this key never protects anything.
async function warmWebCrypto() {
  const key=await crypto.subtle.importKey('raw',new Uint8Array(32),{name:'AES-GCM'},false,['encrypt','decrypt']);
  const iv=new Uint8Array(12),aad=new Uint8Array([1]);
  const sealed=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},key,new Uint8Array([1,2,3]));
  const opened=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},key,sealed));
  await crypto.subtle.digest('SHA-256',opened);
  if(opened.length!==3||opened[2]!==3)throw new Error('warm AES-GCM round trip failed');
  const g=new Uint8Array([4,...GX,...GY]);
  await crypto.subtle.importKey('raw',g,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
}
async function step(name,fn) {
  try { await fn(); status[name]='ok'; }
  catch(error) {
    status[name]='failed:'+String(error?.name??'Error').slice(0,40);
    console.error(JSON.stringify({startupWarm:name,failed:true,error:String(error?.name??'Error').slice(0,40),message:String(error?.message??'').slice(0,160)}));
  }
}
export async function warmStartup() {
  await step('webauthn',warmWebAuthn);
  await step('webcrypto',warmWebCrypto);
  return startupWarmStatus();
}
