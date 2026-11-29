// Typed-email sharing delivery over the existing bounded Brevo transport.
// Server-only: the proof carries the store-minted single-use invite token and the
// canonical recipient mailbox; an HTTP client never supplies a subject, body or address.
import{BrevoMailTransport}from'./brevo-mail.js';
import{shareInviteEmail}from'./email-templates.js';
export function createShareMailDelivery(configuration){
 const transport=new BrevoMailTransport(configuration);
 return async function deliver(proof){
  if(!proof||proof.kind!=='share-invite'||typeof proof.to!=='string'||proof.to.length>254||!/^[A-Za-z0-9_-]{32,512}$/.test(proof.token??'')||!Number.isSafeInteger(proof.expiresAt))throw new TypeError('Server share proof required');
  return transport.submit({to:proof.to,...shareInviteEmail('https://otpanda.github.io/app/#/invite/'+proof.token)});
 };
}
