// Local fail-closed controls for the sharing qualification driver, no Cloudflare.
// Each case runs the real driver against a local HTTP server.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const here = new URL('.', import.meta.url).pathname;
import { waitForReady } from '../qualification/ready.mjs';
const sharing = here + '../qualification/sharing/driver.mjs';
const transfer = here + '../qualification/transfer/driver.mjs';
const batch = here + '../qualification/driver.mjs';

async function withServer(handler, fn) {
  const server = createServer(handler);
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port + '/qualification-test';
  try { return await fn(base); } finally { await new Promise(r => server.close(r)); }
}

function run(driver, base) {
  const cwd = mkdtempSync(join(tmpdir(), 'sharing-driver-'));
  // Each driver writes its result beside its own fixture, so every suite directory it may use exists.
  for (const suite of ['sharing', 'transfer']) {
    mkdirSync(join(cwd, 'qualification', suite), { recursive: true });
  }
  return new Promise(resolve => {
    const child = spawn(process.execPath, [driver, base], { cwd });
    let err = '', out = '';
    child.stderr.on('data', d => { err += d; });
    child.stdout.on('data', d => { out += d; });
    child.on('close', code => resolve({ code, err, out }));
  });
}

test('waits for readiness instead of firing into a not-yet-serving route', async () => {
  let started = Date.now();
  await withServer((req, res) => {
    const late = Date.now() - started < 1500;
    if (req.url.endsWith('/run') && req.method === 'GET' && !late) { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST' && !late) { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({pass:true, checks:[]})); }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.equal(r.code, 0, 'driver stderr: ' + r.err);
  });
});

test('fails closed when readiness never arrives', async () => {
  await withServer((req, res) => { res.writeHead(404); res.end(); }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /readiness timed out;status=404 route=run/);
  });
});

test('a redirected readiness probe is refused without being followed', async () => {
  let followed = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/elsewhere')) { followed++; res.writeHead(200); return res.end('{}'); }
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(302, {location:'/elsewhere'}); return res.end(); }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /readiness redirected;status=302 route=run redirect=manual/);
    assert.equal(followed, 0, 'the client must not follow the redirect');
    assert.ok(!r.err.includes('qualification-test'), 'no fixture prefix in the evidence');
  });
});

test('a redirected run is refused without being followed or re-posted', async () => {
  let posted = 0, followed = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/elsewhere')) { followed++; res.writeHead(200); return res.end('{}'); }
    if (req.url.endsWith('/run') && req.method === 'POST') { posted++; res.writeHead(307, {location:'/elsewhere'}); return res.end(); }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /Run refused a redirect;status=307 route=run redirect=manual/);
    assert.equal(posted, 1, 'the mutating POST is sent exactly once');
    assert.equal(followed, 0, 'the client must not follow the redirect');
  });
});

test('a wrong route or method still fails closed after readiness', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') posted++;
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /Non-JSON HTTP 404;status=404 route=run redirect=manual/);
    // The run request is retried three times on an edge 404 and then fails, so the fixture sees four attempts.
    assert.equal(posted, 4, 'the edge 404 is retried three times and then fails');
    assert.ok(!r.err.includes('qualification-test'), 'no fixture prefix in the evidence');
  });
});

test('an edge 404 on the run is retried and a fresh attempt can pass', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') {
      posted++;
      // Cloudflare's own 404 answers before the Worker, so nothing ran and the request is safe to send again.
      if (posted === 1) { res.writeHead(404, {'content-type':'text/plain; charset=UTF-8'}); return res.end('error code: 1042\n'); }
      res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({pass:true, checks:[]}));
    }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.equal(r.code, 0, 'driver stderr: ' + r.err);
    assert.equal(posted, 2, 'the edge 404 is retried once and the second attempt runs');
  });
});

test('a 409 replay answer is never retried', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') { posted++; res.writeHead(409); return res.end(); }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /Non-JSON HTTP 409;status=409 route=run/);
    assert.equal(posted, 1, 'a 409 is not a retryable shape (and the in-memory guard is not the protection: it does not span isolates)');
  });
});

test('a JSON 404 from the worker is never retried', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') { posted++; res.writeHead(404, {'content-type':'application/json'}); return res.end(JSON.stringify({pass:false, checks:[]})); }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /Sharing qualification failed, HTTP 404/);
    assert.equal(posted, 1, 'a worker answer is measured, not retried');
  });
});

test('an edge 5xx is signalled as retryable and never replayed in place', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') {
      posted++;
      // Cloudflare's error page for a Worker that threw or ran out of resources.
      res.writeHead(500, {'content-type':'text/html; charset=UTF-8'});
      return res.end('<html><body><h1>Error 1101</h1><p>Worker threw exception. error code: 1101</p><p>Ray ID: 9f2c</p></body></html>');
    }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.equal(r.code, 75, 'the step needs a distinct signal to retry against fresh resources');
    assert.match(r.err, /"transient":"edge-5xx"/);
    assert.match(r.err, /"edgeCode":1101/);
    assert.match(r.err, /"status":500/);
    assert.equal(posted, 1, 'the mutating POST is never replayed in place');
    assert.ok(!r.err.includes('Ray ID'), 'no body content in the evidence');
    assert.ok(!r.err.includes('qualification-test'), 'no fixture prefix in the evidence');
  });
});

test('a JSON 500 from the worker is a verdict and is not retried', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') {
      posted++;
      res.writeHead(500, {'content-type':'application/json'});
      return res.end(JSON.stringify({synthetic:true, pass:false, fatal:'boom'}));
    }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.notEqual(r.code, 75, 'the fixture answering is a verdict, not a transient');
    assert.match(r.err, /Sharing qualification failed, HTTP 500/);
    assert.equal(posted, 1, 'a worker answer is measured, not retried');
  });
});

test('the transfer run signals an edge 5xx as retryable and is never replayed in place', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') {
      posted++;
      res.writeHead(500, {'content-type':'text/html; charset=UTF-8'});
      return res.end('<html><body><h1>Error 1101</h1><p>Worker threw exception. error code: 1101</p><p>Ray ID: 9f2c</p></body></html>');
    }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(transfer, base);
    assert.equal(r.code, 75, 'the step needs a distinct signal to retry against fresh resources');
    assert.match(r.err, /"transient":"edge-5xx"/);
    assert.match(r.err, /"edgeCode":1101/);
    assert.equal(posted, 1, 'the mutating POST is never replayed in place');
    assert.ok(!r.err.includes('Ray ID'), 'no body content in the evidence');
    assert.ok(!r.err.includes('qualification-test'), 'no fixture prefix in the evidence');
  });
});

test('the transfer run treats a JSON 500 from the worker as a verdict', async () => {
  let posted = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    if (req.url.endsWith('/run') && req.method === 'POST') {
      posted++;
      res.writeHead(500, {'content-type':'application/json'});
      return res.end(JSON.stringify({synthetic:true, pass:false, checks:[], fatal:'boom'}));
    }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(transfer, base);
    assert.notEqual(r.code, 0);
    assert.notEqual(r.code, 75, 'the fixture answering is a verdict, not a transient');
    assert.match(r.err, /Transfer qualification failed, HTTP 500/);
    assert.equal(posted, 1, 'a worker answer is measured, not retried');
  });
});

test('the batch run signals an edge 5xx as retryable instead of measuring it', async () => {
  let requested = 0;
  await withServer((req, res) => {
    if (req.url.includes('/v1/manage/')) {
      requested++;
      res.writeHead(500, {'content-type':'text/html; charset=UTF-8'});
      return res.end('<html><body><h1>Error 1101</h1><p>Worker threw exception. error code: 1101</p><p>Ray ID: 9f2c</p></body></html>');
    }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(batch, base);
    assert.equal(r.code, 75, 'an edge error is not a measurement');
    assert.match(r.err, /"transient":"edge-5xx"/);
    assert.match(r.err, /"edgeCode":1101/);
    assert.equal(requested, 1, 'the run stops at the first edge error');
    assert.ok(!r.err.includes('Ray ID'), 'no body content in the evidence');
    assert.ok(!r.err.includes('qualification-test'), 'no fixture prefix in the evidence');
  });
});

test('the batch run treats a JSON 500 from the worker as a verdict', async () => {
  await withServer((req, res) => {
    if (req.url.includes('/v1/manage/')) {
      res.writeHead(500, {'content-type':'application/json'});
      return res.end(JSON.stringify({error:'synthetic'}));
    }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(batch, base);
    assert.notEqual(r.code, 0);
    assert.notEqual(r.code, 75, 'the fixture answering is a verdict, not a transient');
  });
});

test('both drivers report a malformed base URL categorically', async () => {
  for (const driver of [sharing, transfer]) {
    const r = await run(driver, 'not a url');
    assert.notEqual(r.code, 0);
    assert.match(r.err, /Invalid qualification base URL/);
    assert.ok(!r.err.includes('not a url'), 'the argument is never echoed');
  }
});

test('a fixture routing 404 and a Cloudflare route 404 are told apart, without body content', async () => {
  // The fixture answers its own routing 404 with an empty body and no content type.
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    res.writeHead(404); res.end();
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /body=empty ct=none len=empty/);
  });
  // Cloudflare's own route 404 is text/plain "error code: 1042", 17 bytes.
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    res.writeHead(404, {'content-type':'text/plain; charset=UTF-8'}); res.end('error code: 1042\n');
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /body=text ct=text len=short/);
    assert.ok(!r.err.includes('error code'), 'no body content in the evidence');
  });
});

test('an arbitrary server-controlled content type is reduced to a category, never printed', async () => {
  const injected = 'application/x-' + 'secretvalue123';
  await withServer((req, res) => {
    if (req.url.endsWith('/run') && req.method === 'GET') { res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true})); }
    res.writeHead(404, {'content-type': injected}); res.end('nope');
  }, async base => {
    const r = await run(sharing, base);
    assert.notEqual(r.code, 0);
    assert.match(r.err, /ct=other/);
    assert.ok(!r.err.includes(injected), 'the header value never appears');
    assert.ok(!r.err.includes('secretvalue123'), 'no fragment of the header appears');
  });
});

test('readiness waits for the fixture route, refuses a redirect, and fails closed', async () => {
  let calls = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/qual-ready')) {
      calls++;
      if (calls < 3) { res.writeHead(404); return res.end(); }
      res.writeHead(200, {'content-type':'application/json'}); return res.end(JSON.stringify({ready:true}));
    }
    res.writeHead(404); res.end();
  }, async base => {
    await waitForReady(base, {delayMs: 1});
    assert.equal(calls, 3, 'it waits through the propagation window instead of firing into it');
  });

  let followed = 0;
  await withServer((req, res) => {
    if (req.url.endsWith('/elsewhere')) { followed++; res.writeHead(200); return res.end('{}'); }
    res.writeHead(302, {location:'/elsewhere'}); res.end();
  }, async base => {
    await assert.rejects(() => waitForReady(base, {delayMs: 1}), /readiness redirected;status=302 redirect/);
    assert.equal(followed, 0, 'a redirect is never followed');
  });

  await withServer((req, res) => { res.writeHead(404); res.end(); }, async base => {
    await assert.rejects(() => waitForReady(base, {delayMs: 1, tries: 3}), (error) => {
      assert.match(error.message, /readiness timed out;status=404/);
      assert.ok(!error.message.includes('qualification-test'), 'no fixture prefix in the evidence');
      return true;
    });
  });
});
