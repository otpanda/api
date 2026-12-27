// Isolated synthetic Worker for the sharing qualification. Never imported by production.
// One POST /<prefix>/run executes the checks once against the temporary D1 database, then refuses further runs.
import { runChecks } from './checks.js';
let used = false;
export default {
  async fetch(request, env) {
    const u = new URL(request.url), prefix = '/' + env.FIXTURE_PREFIX;
    // Read-only readiness, mirroring the transfer fixture: a freshly deployed
    // workers.dev route can answer 404 for a while, so the driver waits here
    // instead of firing the single mutating POST into that window.
    if (u.pathname === prefix + '/ready' && request.method === 'GET') return Response.json({synthetic:true, ready:true});
    // Readiness has to cover the exact route the driver will use: /ready proves the
    // hostname answers, not that the mutating path is routable yet. A GET on /run is
    // read-only here and never consumes the run.
    if (u.pathname === prefix + '/run' && request.method === 'GET') return Response.json({synthetic:true, ready:true, method:'POST'});
    if (u.pathname !== prefix + '/run' || request.method !== 'POST') return new Response(null, { status: 404 });
    if (used) return new Response(null, { status: 409 });
    used = true;
    try { return Response.json(await runChecks(env.DB)); }
    catch (e) { return Response.json({ synthetic: true, pass: false, fatal: String(e?.message ?? e).slice(0, 400) }, { status: 500 }); }
  }
};
