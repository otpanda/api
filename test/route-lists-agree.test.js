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

// Paths whose handler answers 404 itself for a request it cannot use, so a 404 here is the handler's
// answer rather than the router refusing the path. Kept explicit and short: anything else answering 404
// is drift.
const handlerOwnsIts404 = new Set(['/auth/phone-signin/wait']);

// Groups this harness does not build. Each needs configuration the test does not provide, so its handler
// is absent and the router answers 404 - indistinguishable from drift, which is why these are named here
// instead of being inferred from the response:
//   - /auth/extension/* and the realtime routes: need the extension host (redirects, cipher, its own
//     limiters) and the realtime host.
//   - /auth/signup/*, /auth/native/signup/*: served by the browser adapter, not this host.
//   - /auth/recovery/email/*, /auth/native/recovery/email/*: need the recovery mail transport.
//   - /auth/google/*, /auth/native/google/*, /v1/manage/google/link/*: need Google client configuration.
//   - /v1/manage/totp-codes, /.well-known/assetlinks.json: need the batch generator and the Android
//     signing fingerprints.
// They are still covered by the two structural checks above; what they do not get is the request probe.
// At the time of writing that is 50 of 202 paths, so the probe covers 152; the number is stated rather
// than left to be guessed from a green tick.
const notExercised = p =>
  p.startsWith('/auth/extension/') ||
  p.startsWith('/auth/recovery/') ||
  p.startsWith('/auth/native/recovery/') ||
  p.startsWith('/auth/signup/') ||
  p.startsWith('/auth/native/signup/') ||
  p.startsWith('/auth/google/') ||
  p === '/auth/callback' ||
  p === '/auth/start' ||
  p.startsWith('/auth/native/google/') ||
  p.startsWith('/v1/manage/google/') ||
  p === '/v1/manage/totp-codes' ||
  p === '/.well-known/assetlinks.json' ||
  realtime.has(p);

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
  const runtime = createIdentityRuntime({
    db, keys: {}, activeKeyId: 'k', trustedRequestKey: async () => '203.0.113.9', clock: () => NOW, native: true,
    deliverRecoveryMail: async () => {},
    deliverShareMail: async () => {},
    // The extension routes only exist when the runtime is given an extension
    // profile, exactly as in production. Without it the handler is absent and the
    // router answers 404, which is indistinguishable from drift.
    extension: { enabled: true, redirects: { app: APP + '/app-return', web: APP + '/ext-return' }, origins: [APP] },
  });
  const edge = createIdentityEdgeHost({ nativeApi: true, extensionApi: true, extensionOrigins: [APP], realtime: { extension: { edgeAddress: yes, edgeGlobal: yes } }, resolveTrustedIngress: () => '192.0.2.1', edgeAddress: yes, edgeAuthGlobal: yes, edgeReadGlobal: yes, initialize: async () => runtime });
  try {
    const paths = [...deployedRoutePaths].filter(p => !notExercised(p));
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
      // The router's own 404 is what a missing dispatch entry looks like, and a
      // handler can answer 404 for a request it cannot use. The two are only
      // told apart by knowing which paths own their 404, so that list is
      // explicit and short rather than inferred from the response.
      const handlerOwns404 = handlerOwnsIts404.has(path);
      const routed = statuses.some(s => !s.endsWith(':404'));
      assert.ok(
        routed || handlerOwns404,
        path + ' was routed nowhere: ' + statuses.join(' ') +
          (handlerOwns404 ? ' (expected: the handler owns this 404)' : ''),
      );
      if (handlerOwns404) {
        assert.ok(
          statuses.some(s => s.endsWith(':404')),
          path + ' is listed as owning its 404 but answered otherwise: ' + statuses.join(' '),
        );
      }
    }
    const unknown = await edge.fetch(new Request(API + '/v1/manage/not-a-route', {
      method: 'POST', headers: { Origin: APP, 'Content-Type': 'application/json' }, body: '{}',
    }));
    assert.equal(unknown.status, 404, 'an unknown path still 404s, so the check above is not vacuous');
  } finally { db.sqlite.close(); }
});
