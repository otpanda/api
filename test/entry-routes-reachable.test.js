// Every entry-management route the handler serves must be reachable at each layer in front of it, or the
// request is answered 404 before the handler ever runs.
//
// api#262: entry/bin and entry/restore shipped in the handler and in the deployed worker, but were missing
// from two dispatch tables — the edge's path map (identity-edge-host.js) and the runtime's own list
// (identity-runtime.js). Production answered {"error":"not_found"} to both, so Recently deleted could never
// load and Restore could never work. The edge-only test I first wrote passed while the outage continued,
// which is why this one goes through the real runtime: a bogus bearer must reach auth and be refused there
// (401), never the router's 404.
import test from 'node:test';
import assert from 'node:assert/strict';
import { database } from './sqlite-helper.js';
import { ENTRY_MANAGE_PATHS } from '../src/entry-manage-http.js';
import { isIdentityPath, createIdentityEdgeHost } from '../src/identity-edge-host.js';
import { createIdentityRuntime } from '../src/identity-runtime.js';

const NOW = 1_800_000_000_000, API = 'https://otpanda-api.abrahammurciano.workers.dev', APP = 'https://otpanda.github.io';
const yes = { limit: async () => ({ success: true }) };

async function host() {
  const db = database();
  const runtime = createIdentityRuntime({ db, keys: {}, activeKeyId: 'k', trustedRequestKey: async () => '203.0.113.9', clock: () => NOW, native: true });
  const edge = createIdentityEdgeHost({ nativeApi: true, resolveTrustedIngress: () => '192.0.2.1', edgeAddress: yes, edgeAuthGlobal: yes, edgeReadGlobal: yes, initialize: async () => runtime });
  return { db, edge };
}

test('every entry-management route is an identity path at the edge', () => {
  for (const path of ENTRY_MANAGE_PATHS) {
    assert.ok(isIdentityPath(path), path + ' is served by the entry handler but unknown to the edge');
  }
});

test('every entry-management route reaches auth through the edge and the real runtime, never the router 404', async () => {
  const { db, edge } = await host();
  try {
    for (const path of ENTRY_MANAGE_PATHS) {
      for (const origin of [APP, null]) {
        const response = await edge.fetch(new Request(API + path, {
          method: 'POST',
          headers: { ...(origin ? { Origin: origin } : {}), Authorization: 'Bearer not-a-real-token', 'Content-Type': 'application/json' },
          body: '{}',
        }));
        const body = await response.text();
        assert.notEqual(response.status, 404, path + (origin ? ' with a web Origin' : ' without an Origin') + ' was routed nowhere: ' + body);
        assert.equal(response.status, 401, path + (origin ? ' with a web Origin' : ' without an Origin') + ' should fail at auth: ' + body);
      }
    }
  } finally { db.sqlite.close(); }
});

test('the bin and restore routes are among them', () => {
  assert.ok(ENTRY_MANAGE_PATHS.includes('/v1/manage/entry/bin'));
  assert.ok(ENTRY_MANAGE_PATHS.includes('/v1/manage/entry/restore'));
});
