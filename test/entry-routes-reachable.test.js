// Every entry-management route the handler serves must also be a path the identity edge knows, or the
// request is answered 404 before the handler ever runs.
//
// api#262: entry/bin and entry/restore shipped in the handler and in the deployed worker, but were missing
// from the edge's path tables, so production answered {"error":"not_found"} to both. Recently deleted could
// never load, even with an empty bin, and Restore could never work. This test is the guard: add a route to
// ENTRY_MANAGE_PATHS and the edge must know it, or CI fails here rather than in a release.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ENTRY_MANAGE_PATHS } from '../src/entry-manage-http.js';
import { isIdentityPath } from '../src/identity-edge-host.js';

test('every entry-management route is an identity path at the edge', () => {
  for (const path of ENTRY_MANAGE_PATHS) {
    assert.ok(isIdentityPath(path), path + ' is served by the entry handler but unknown to the edge');
  }
});

test('the bin and restore routes are among them', () => {
  assert.ok(ENTRY_MANAGE_PATHS.includes('/v1/manage/entry/bin'));
  assert.ok(ENTRY_MANAGE_PATHS.includes('/v1/manage/entry/restore'));
  assert.ok(isIdentityPath('/v1/manage/entry/bin'));
  assert.ok(isIdentityPath('/v1/manage/entry/restore'));
});
