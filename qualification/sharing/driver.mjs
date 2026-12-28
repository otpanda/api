// POSTs once to the isolated Worker and fails unless every synthetic check passed. Usage: node driver.mjs <base-url-with-prefix>
import { writeFileSync } from 'node:fs';
// Safe routing evidence: status, whether fetch followed a redirect, and the
// final path. Never a body, a header, a token or an account identifier.
// Categorical only: never the randomized fixture prefix or a reflected URL.
// A malformed base URL is reported categorically: the argument itself is
// never echoed into CI output.
let base;
try { base = new URL(process.argv[2]); } catch { throw Error('Invalid qualification base URL'); }
const target = base.href.replace(/\/$/, '');
const basePath = base.pathname;
const where = r => { const p = new URL(r.url).pathname; return p === basePath + '/ready' ? 'ready' : p === basePath + '/run' ? 'run' : 'other'; };
const ev = r => 'status=' + r.status + ' route=' + where(r) + ' redirect=manual';
// Categorical response shape: which layer answered, without any body content.
// The fixture's own 404 is empty with no content-type; Cloudflare's route 404
// is text/plain "error code: 1042"; a JSON body means a worker handler spoke.
// The content type is server-controlled, so it is reduced to a fixed
// allowlisted category and never printed as a value.
const contentTypeClass = ct => {
  const value = ct.split(';')[0].trim().toLowerCase();
  if (value === '') return 'none';
  if (value === 'application/json') return 'json';
  if (value === 'text/plain') return 'text';
  return 'other';
};
// Cloudflare's own error pages name a numeric code ("error code: 1101"). That number is
// the only thing ever taken from a body here: it is categorical, it carries no reflected
// URL and no fixture prefix, and it says which edge error answered. Anything else is 'none'.
const edgeCode = body => { const m = /error code:\s*(\d{4})/i.exec(body); return m ? Number(m[1]) : 'none'; };
const shape = (r, body) => {
  const ct = contentTypeClass(r.headers.get('content-type') || '');
  const kind = body.length === 0 ? 'empty' : ct === 'json' ? 'json' : ct === 'text' ? 'text' : 'other';
  const len = body.length === 0 ? 'empty' : body.length < 64 ? 'short' : 'long';
  return ' body=' + kind + ' ct=' + ct + ' len=' + len;
};

// Wait only on the read-only readiness route; never replay the mutating run.
// A redirect is not readiness: it means this is not the fixture route.
let ready = false, lastReady = 'none';
for (let n = 0; n < 30; n++) {
  let r;
  // Poll the same path the mutating call uses, with GET, so readiness covers the
  // route itself and not just the hostname.
  try { r = await fetch(target + '/run', { redirect: 'manual' }); }
  catch (e) { lastReady = 'threw ' + (e?.message ?? e); }
  if (r) {
    const body = await r.text();
    lastReady = ev(r) + shape(r, body);
    // Never follow a redirect: a 3xx is refused here, before any request is re-issued.
    if (r.status >= 300 && r.status < 400) throw Error('Synthetic Worker readiness redirected;' + lastReady);
    if (r.status === 200) { try { ready = JSON.parse(body).ready === true; } catch { ready = false; } }
  }
  if (ready) break;
  await new Promise(resolve => setTimeout(resolve, 2000));
}
if (!ready) throw Error('Synthetic Worker readiness timed out;' + lastReady);
// Cloudflare's own 404 is answered at the edge before the Worker runs, so the run request is retried on that
// shape only: a 404 whose body is not JSON. A JSON 404 is the fixture answering, a redirect, a 5xx and a
// transport error are all refused at once. A replay is safe for the reason that matters: the fixture answers 404
// only before it starts work, so a request that reached the Worker has already answered something other than 404.
// The in-memory one-shot guard is not the protection: it does not span isolates.
let res, text, data, transient = 0;
for (;;) {
  res = await fetch(target + '/run', { method: 'POST', redirect: 'manual' });
  text = await res.text();
  if (res.status >= 300 && res.status < 400) throw Error('Run refused a redirect;' + ev(res) + shape(res, text));
  let parsed;
  try { parsed = JSON.parse(text); } catch {
    if (res.status === 404 && transient < 3) { transient++; console.log(JSON.stringify({ kind: 'sharing', transientRetry: transient, status: res.status })); await new Promise(r => setTimeout(r, 3000)); continue; }
    // A 5xx that is not JSON is the edge answering instead of the Worker: an error page,
    // not a verdict. The fixture's own failure is a JSON 500 (worker.js answers
    // {pass:false,fatal} with status 500), so it never reaches this branch. The edge
    // cannot say whether the run started, and the fixture's one-shot guard does not span
    // isolates, so the run is NOT replayed here. Exit 75 tells the step to retry the whole
    // attempt against a fresh database and Worker, which is the only replay that cannot
    // double-write. Everything else stays a verdict and fails at once.
    if (res.status >= 500) {
      console.error(JSON.stringify({ kind: 'sharing', transient: 'edge-5xx', status: res.status, edgeCode: edgeCode(text) }));
      process.exit(75);
    }
    throw Error('Non-JSON HTTP ' + res.status + ';' + ev(res) + shape(res, text));
  }
  data = parsed; break;
}
writeFileSync('qualification/sharing/sharing-result.json', JSON.stringify(data, null, 2));
for (const c of data.checks ?? []) console.log(c.pass ? 'PASS' : 'FAIL', c.name, c.error ?? '');
if (data.fatal) console.log('FATAL', data.fatal);
if (res.status !== 200 || data.pass !== true) { console.error('Sharing qualification failed, HTTP ' + res.status); process.exit(1); }
console.log('All sharing qualification checks passed on remote D1.');
