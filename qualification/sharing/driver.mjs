// POSTs once to the isolated Worker and fails unless every synthetic check passed. Usage: node driver.mjs <base-url-with-prefix>
import { writeFileSync } from 'node:fs';
// Safe routing evidence: status, whether fetch followed a redirect, and the
// final path. Never a body, a header, a token or an account identifier.
const route = r => ' status=' + r.status + ' redirected=' + r.redirected + ' path=' + new URL(r.url).pathname;
// Wait only on the read-only readiness route; never replay the mutating run.
// A redirect is not readiness: it means this is not the fixture route.
let ready = false, lastReady = 'none';
for (let n = 0; n < 30; n++) {
  try {
    const r = await fetch(process.argv[2] + '/ready');
    lastReady = route(r);
    if (r.redirected) break;
    ready = r.status === 200 && (await r.json()).ready === true;
  } catch (e) { lastReady = 'threw ' + (e?.message ?? e); }
  if (ready) break;
  await new Promise(resolve => setTimeout(resolve, 2000));
}
if (!ready) throw Error('Synthetic Worker readiness timed out;' + lastReady);
const res = await fetch(process.argv[2] + '/run', { method: 'POST' });
const text = await res.text(); let data;
if (res.redirected) throw Error('Run was redirected;' + route(res));
try { data = JSON.parse(text); } catch { throw Error('Non-JSON HTTP ' + res.status + ';' + route(res)); }
writeFileSync('qualification/sharing/sharing-result.json', JSON.stringify(data, null, 2));
for (const c of data.checks ?? []) console.log(c.pass ? 'PASS' : 'FAIL', c.name, c.error ?? '');
if (data.fatal) console.log('FATAL', data.fatal);
if (res.status !== 200 || data.pass !== true) { console.error('Sharing qualification failed, HTTP ' + res.status); process.exit(1); }
console.log('All sharing qualification checks passed on remote D1.');
