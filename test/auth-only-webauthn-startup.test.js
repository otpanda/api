import test from 'node:test';
import assert from 'node:assert/strict';
import {build} from 'esbuild';
// Bundle like wrangler does and check where the WebAuthn library initializes.
async function bundle(entry){
 const r=await build({entryPoints:[entry],bundle:true,write:false,format:'esm',platform:'neutral',mainFields:['module','main'],conditions:['import','workerd','worker','browser'],external:['cloudflare:*','node:*'],logLevel:'silent'});
 return r.outputFiles[0].text;
}
function initName(code){
 const m=code.match(/var (init_\w+) = __esm\(\{\s*"[^"]*@simplewebauthn\/server\/esm\/index\.js"/);
 assert.ok(m,'WebAuthn library initializer not found in bundle');
 return m[1];
}
test('auth-only worker initializes the WebAuthn library at startup, outside any request',async()=>{
 const code=await bundle(new URL('../src/auth-only-worker.js',import.meta.url).pathname);
 assert.match(code,new RegExp('^'+initName(code)+'\\(\\);$','m'));
});
test('passkey verifier alone keeps the library lazy for other workers',async()=>{
 const code=await bundle(new URL('../src/passkey-verifier.js',import.meta.url).pathname);
 assert.doesNotMatch(code,new RegExp('^'+initName(code)+'\\(\\);$','m'));
});
test('startup warm-up runs both steps successfully',async()=>{
 const {warmStartup,startupWarmStatus}=await import('../src/startup-warm.js');
 assert.deepEqual(await warmStartup(),{webauthn:'ok',webcrypto:'ok'});assert.deepEqual(startupWarmStatus(),{webauthn:'ok',webcrypto:'ok'});
});
