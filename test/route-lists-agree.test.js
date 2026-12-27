// Every route the edge will route must also be in the deployed worker's own list, and the other way round.
//
// api#262: entry/bin and entry/restore were served by the handler, listed by the edge and absent from the
// deployed worker's top-level `paths` set, so production answered 404 before anything ran. The entry-routes
// test pins that one group through the real runtime; this one walks every path either list knows, in both
// directions, so the next group cannot drift the same way without a failure here.
import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { deployedRoutePaths } from '../src/auth-only-worker.js';
import { identityRouteMethods, createIdentityEdgeHost } from '../src/identity-edge-host.js';
import { createIdentityRuntime } from '../src/identity-runtime.js';
import { ENTRY_MANAGE_PATHS } from '../src/entry-manage-http.js';
import { sharingManagementPaths } from '../src/sharing-routes-http.js';
import { APPROVAL_PATHS } from '../src/approvals-http.js';

const NOW = 1_800_000_000_000, API = 'https://otpanda-api.abrahammurciano.workers.dev', APP = 'https://otpanda.github.io';
const yes = { limit: async () => ({ success: true }) };

// The optional realtime routes are mounted only while realtime is configured, so they are absent from the
// deployed list on purpose; the worker adds them back at request time.
const realtime = new Set(['/auth/realtime/ticket', '/auth/realtime', '/auth/extension/realtime/ticket', '/auth/extension/realtime']);

// Signup is served by the browser adapter, not the identity edge: the deployed worker lists these paths
// because it accepts them, but they are never routed through this host.
const notIdentity = p => p.startsWith('/auth/signup/') || p.startsWith('/auth/native/signup/');

test('every path the edge routes is in the deployed worker route list', () => {
  const missing = [...identityRouteMethods.keys()].filter(p => !realtime.has(p) && !deployedRoutePaths.has(p));
  assert.deepEqual(missing, [], 'the edge routes these and the deployed worker would 404 them: ' + missing.join(', '));
});

test('every path the deployed worker lists is routed by the edge', () => {
  const unrouted = [...deployedRoutePaths].filter(p => !identityRouteMethods.has(p) && !notIdentity(p));
  assert.deepEqual(unrouted, [], 'the deployed worker accepts these but the edge does not route them: ' + unrouted.join(', '));
});

test('every handler-exported route is in both lists', () => {
  const groups = { entry: ENTRY_MANAGE_PATHS, sharing: sharingManagementPaths, approvals: APPROVAL_PATHS };
  for (const [group, paths] of Object.entries(groups)) {
    for (const path of paths) {
      assert.ok(identityRouteMethods.has(path), group + ' route ' + path + ' is not routed by the edge');
      assert.ok(deployedRoutePaths.has(path), group + ' route ' + path + ' is not in the deployed worker route list');
    }
  }
});

test('every listed route reaches auth through the real runtime, never the router 404', async () => {
  const db = database();
  const runtime = createIdentityRuntime({ db, keys: {}, activeKeyId: 'k', trustedRequestKey: async () => '203.0.113.9', clock: () => NOW, native: true });
  const edge = createIdentityEdgeHost({ nativeApi: true, extensionApi: true, resolveTrustedIngress: () => '192.0.2.1', edgeAddress: yes, edgeAuthGlobal: yes, edgeReadGlobal: yes, initialize: async () => runtime });
  try {
    const paths = [...deployedRoutePaths].filter(p => !notIdentity(p) && !realtime.has(p));
    for (const path of paths) {
      // A path counts as routed when any method it allows gets past the router. Some handlers answer
      // 404/400 for a request they cannot use (a long-poll without a ticket, for instance), so the
      // router's own 404 is only proven absent when every allowed method answers it.
      const allowed = identityRouteMethods.get(path) ?? ['POST'];
      const statuses = [];
      for (const method of allowed) {
        const response = await edge.fetch(new Request(API + path, {
          method,
          headers: { Origin: APP, Authorization: 'Bearer not-a-real-token', 'Content-Type': 'application/json' },
          body: method === 'GET' ? undefined : '{}',
        }));
        statuses.push(method + ':' + response.status);
        await response.text();
      }
      if (statuses.every(s => s.endsWith(':404'))) {
        // A method the edge does not allow is refused as 405 only when the edge knows the path, which is
        // how a long-poll route (one allowed method, a handler-level 404 without a ticket) still proves it
        // was routed rather than dropped by the router.
        const other = allowed.includes('POST') ? 'GET' : 'POST';
        const refusal = await edge.fetch(new Request(API + path, {
          method: other,
          headers: { Origin: APP, Authorization: 'Bearer not-a-real-token', 'Content-Type': 'application/json' },
          body: other === 'GET' ? undefined : '{}',
        }));
        await refusal.text();
        statuses.push(other + ':' + refusal.status);
      }
      assert.ok(statuses.some(s => !s.endsWith(':404')), path + ' was routed nowhere: ' + statuses.join(' '));
    }
    const unknown = await edge.fetch(new Request(API + '/v1/manage/not-a-route', {
      method: 'POST', headers: { Origin: APP, 'Content-Type': 'application/json' }, body: '{}',
    }));
    assert.equal(unknown.status, 404, 'an unknown path still 404s, so the check above is not vacuous');
  } finally { db.sqlite.close(); }
});
