import test from 'node:test';
import assert from 'node:assert/strict';
import {database} from './sqlite-helper.js';
import {authenticator} from './passkey-fixture.js';
import {AccountIdentityService} from '../src/account-identity.js';
import {PasskeySignupService} from '../src/passkey-signup.js';
import {PasskeyService} from '../src/passkey-service.js';
import {PasskeyVerifier} from '../src/passkey-verifier.js';
import {createExtraVerificationHttp} from '../src/extra-verification-http.js';
const NOW=1800000000000,clock=()=>NOW;
test('194: signed Android passkey enables extra verification with email-only recovery on',async()=>{
 const db=database(),a=authenticator(),identity=new AccountIdentityService(db,{clock}),signup=new PasskeySignupService(db,{clock});
 const e=await identity.issueEmailChallenge({purpose:'signup-email',email:'a@example.com'});
 const c=await signup.begin({email:'a@example.com',emailToken:e.token,binding:'binding'});
 const account=await signup.finish({token:c.token,binding:'binding',response:a.registration({expected:c.options.challenge})});
 const origin='android:apk-key-hash:'+'A'.repeat(43);
 const passkeys=new PasskeyService(db,{clock,verifier:new PasskeyVerifier({androidOrigins:[origin]})});
 const sessions={authenticate:async()=>({...account,deviceId:'test-device',clientKind:'android'})};
 const http=createExtraVerificationHttp({db,sessions,clock,passkeys,native:true});
 const post=(path,value)=>http.fetch(new Request('https://otpanda-api.abrahammurciano.workers.dev/v1/manage/security/'+path,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer test'},body:JSON.stringify(value)}),{clientAddress:'synthetic'});
 db.sqlite.prepare('INSERT INTO email_recovery_optin(owner_id,enabled_at,generation,delay_ms) VALUES(?,?,?,604800000)').run(account.ownerId,NOW,account.generation);
 // Both setting combinations now allow normal passkey-authorized changes.
 for(const [on,counter] of [[true,1],[false,2]]){
  if(!on)db.sqlite.prepare('DELETE FROM email_recovery_optin').run();
  const begin=await post('begin',{enabled:true,warningAccepted:true});assert.equal(begin.status,200);const b=await begin.json();
  const finish=await post('finish',{enabled:true,warningAccepted:true,token:b.token,response:a.assertion({expected:b.options.challenge,origin,counter})});
  assert.equal(finish.status,200);assert.deepEqual(await finish.json(),{enabled:true});
  assert.equal(db.sqlite.prepare('SELECT counter FROM passkey_credentials').get().counter,counter);
 }
 db.sqlite.close();
});
test('0081 upgrade preserves existing settings and removes only exclusion guards',()=>{
 const migration='0081_recovery_with_extra_verification.sql';
 for(const kind of ['recovery','protection']){
  const db=database(':memory:',{skip:[migration]});
  db.sqlite.prepare("INSERT INTO accounts(owner_id,created_at) VALUES('upgrade-owner',?)").run(NOW);
  db.sqlite.prepare("INSERT INTO account_security(owner_id) VALUES('upgrade-owner')").run();
  const recovery=()=>db.sqlite.prepare("INSERT INTO email_recovery_optin VALUES('upgrade-owner',?,0,604800000)").run(NOW);
  const protection=()=>db.sqlite.prepare("INSERT INTO new_device_verification VALUES('upgrade-owner',?,0)").run(NOW);
  (kind==='recovery'?recovery:protection)();
  assert.throws(kind==='recovery'?protection:recovery,/exclusive settings/);
  const before=db.sqlite.prepare('SELECT name FROM sqlite_master WHERE type=\'trigger\'').all().map(x=>x.name);
  db.migrate(migration);
  (kind==='recovery'?protection:recovery)();
  assert.equal(db.sqlite.prepare('SELECT enabled_at FROM email_recovery_optin').get().enabled_at,NOW);
  assert.equal(db.sqlite.prepare('SELECT enabled_at FROM new_device_verification').get().enabled_at,NOW);
  const after=db.sqlite.prepare('SELECT name FROM sqlite_master WHERE type=\'trigger\'').all().map(x=>x.name);
  assert.deepEqual(before.filter(n=>!['email_recovery_optin_exclusive','new_device_verification_exclusive'].includes(n)),after);
  db.sqlite.close();
 }
});
