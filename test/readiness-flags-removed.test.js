// Source consistency regression: planned features are enabled from the start (user
// policy, 2026-11-29). No readiness switches that disable features pending readiness;
// only permanent platform exclusions and real security configuration may gate a route.
// These exact flag names must never reappear in source or deployment config.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
const FLAGS=['NATIVE_AUTH_ENABLED','SHARING_ENABLED','TOTP_BATCH_IMPORT_ENABLED','TOTP_EXPORT_ENABLED','SEED_SYNC_ENABLED','EXTENSION_AUTH_ENABLED'];
test('no readiness-enable switches anywhere in src or deployment config',()=>{
 const files=[...readdirSync(new URL('../src/',import.meta.url)).filter(f=>f.endsWith('.js')).map(f=>'src/'+f),'wrangler.jsonc'];
 for(const f of files){const text=readFileSync(new URL('../'+f,import.meta.url),'utf8');
  for(const flag of FLAGS)assert.ok(!text.includes(flag),f+' must not reference '+flag);}});
