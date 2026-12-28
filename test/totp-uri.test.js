import test from 'node:test';
import assert from 'node:assert/strict';
import {parseTotpUri} from '../src/totp-uri.js';
import {totp} from '../src/totp.js';
const secret='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',base='otpauth://totp/Example:alice%40example.test?secret='+secret;
test('standard TOTP provisioning parameters feed RFC6238 generator',async()=>{const p=parseTotpUri(base+'&issuer=Example&digits=8');assert.equal(p.accountName,'alice@example.test');assert.equal(p.issuer,'Example');assert.equal(p.period,30);assert.equal(p.algorithm,'SHA-1');assert.equal(await totp(p.secretBytes(),{...p,unixSeconds:59}),'94287082');});
test('digits 9 and 10 are accepted',()=>{for(const d of ['9','10']){const p=parseTotpUri(base+'&digits='+d);assert.equal(p.digits,Number(d));assert.ok(p.secretBytes().length>=10);}});
test('encoded label delimiter spaces literal plus and explicit algorithms are preserved',()=>{const p=parseTotpUri('otpauth://totp/ACME%20Co%3A%20alice+work?secret='+secret+'&issuer=ACME%20Co&algorithm=SHA256&period=60&digits=8');assert.equal(p.issuer,'ACME Co');assert.equal(p.accountName,'alice+work');assert.equal(p.algorithm,'SHA-256');assert.equal(p.period,60);});
test('issuer optional, unknown service not inferred, seed private and copied on explicit read',()=>{const p=parseTotpUri('otpauth://totp/alice?secret='+secret);assert.equal(p.issuer,null);assert.equal(p.digits,6);assert.equal(JSON.stringify(p),'{"type":"ProvisionedTotp","redacted":true}');assert.equal(String(p),'ProvisionedTotp(redacted)');const b=p.secretBytes();b.fill(0);assert.notEqual(p.secretBytes()[0],0);assert.ok(!Object.values(p).includes(secret));});
test('reject ambiguity, malformed URI, unsupported modes and unsafe parameters without echoing secrets',()=>{for(const uri of [base+'&secret='+secret,base+'&issuer=Other',base+'&counter=1',base+'&digits=11',base+'&digits=06',base+'&algorithm=sha1',base+'&period=0',base+'&period=86401',base+'&period=030',base+'#fragment',base+'&unexpected=1',base.replace('totp/','hotp/'),base.replace('totp/','totp:443/'),base.replace('Example:','Example:Other:'),base.replace('Example:','Example%ZZ:'),base.replace('Example:','Example%00:'),base.replace(secret,'AA'),base.replace(secret,'A'.repeat(209)),base+'&issuer=',base+'&issuer=%FF',base.replace('alice',' alice'),base.replace('secret=','secret'),base.replace('secret=','secret=%ZZ'),base+'&%73ecret='+secret]){assert.throws(()=>parseTotpUri(uri),e=>e instanceof TypeError&&!e.message.includes(secret));}});

test('canonical Base32 tail aliases reject and SHA512 parameters stay explicit',()=>{assert.throws(()=>parseTotpUri(base.replace(secret,'MZXW6YTBOI======')));assert.throws(()=>parseTotpUri(base.replace(secret,'MZXW6YTBOJQ')));const p=parseTotpUri(base+'&algorithm=SHA512&period=45');assert.equal(p.algorithm,'SHA-512');assert.equal(p.period,45);});
test('labels refuse invisible and format characters, and keep ordinary non-ASCII',()=>{
 // The app's own rule (lib/offline_totp/google_migration.dart) is the source of truth for what a label
 // may carry; the api used to accept several of these and would carry an unreadable name into an entry.
 for(const ch of ['\u0000','\u001f','\u007f','\u0085','\u00ad','\u061c','\u180e','\u200b','\u200c','\u200d','\u200e','\u200f','\u2028','\u2029','\u202a','\u202e','\u2060','\u2066','\u2069','\u206f','\ufeff','\ufff9','\ufffb',':']){
  assert.throws(()=>parseTotpUri('otpauth://totp/Example:al'+ch+'ice?secret='+secret+'&issuer=Example'),/Invalid or unsupported/,JSON.stringify(ch));
  // No colon in this label, so the issuer parameter is the only label the guard sees.
  assert.throws(()=>parseTotpUri('otpauth://totp/alice?secret='+secret+'&issuer=Exa'+ch+'mple'),/Invalid or unsupported/,JSON.stringify(ch));
 }
 for(const label of ['Café','日本語','Ünïcode account','Емейл']){
  const p=parseTotpUri('otpauth://totp/'+encodeURIComponent('Example')+':'+encodeURIComponent(label)+'?secret='+secret+'&issuer=Example');
  assert.equal(p.accountName,label,'ordinary non-ASCII text is still a label');
 }
});
test('a vendor extension in the link is ignored, not fatal',()=>{
 // Sites and apps add their own fields; the code they describe is still usable, so an unknown parameter
 // no longer costs someone the account.
 const p=parseTotpUri(base+'&issuer=Example&image='+encodeURIComponent('https://example.test/icon.png')+'&color=blue&lock=true');
 assert.equal(p.accountName,'alice@example.test');assert.equal(p.issuer,'Example');
 // A duplicate of a parameter we do use is ambiguous, not merely extra.
 assert.throws(()=>parseTotpUri(base+'&secret='+secret),/Invalid or unsupported/);
 // A counter means the code is counter-based whatever the link claims, and a time-based code for it
 // would simply be wrong.
 assert.throws(()=>parseTotpUri(base+'&counter=5'),/Invalid or unsupported/);
 assert.throws(()=>parseTotpUri(base+'&counter='),/Invalid or unsupported/);
});
test('a vendor extension in the link is ignored, not fatal',()=>{
 // Sites and apps add their own fields; the code they describe is still usable, so an unknown parameter
 // no longer costs someone the account.
 const p=parseTotpUri(base+'&issuer=Example&image='+encodeURIComponent('https://example.test/icon.png')+'&color=blue&lock=true');
 assert.equal(p.accountName,'alice@example.test');assert.equal(p.issuer,'Example');
 // A duplicate of a parameter we do use is ambiguous, not merely extra.
 assert.throws(()=>parseTotpUri(base+'&secret='+secret),/Invalid or unsupported/);
 // A counter means the code is counter-based whatever the link claims, and a time-based code for it
 // would simply be wrong.
 assert.throws(()=>parseTotpUri(base+'&counter=5'),/Invalid or unsupported/);
 assert.throws(()=>parseTotpUri(base+'&counter='),/Invalid or unsupported/);
});
