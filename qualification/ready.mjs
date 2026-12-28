// Waits for a deployed synthetic fixture to answer its own read-only readiness route before the first real request.
// A workers.dev hostname that already resolves can still be propagating, and a request fired into that window gets
// Cloudflare's HTML 404 at the edge, which reads as a failing code path rather than an unfinished deployment
// (otpanda/api#257, #261). Nothing here is retried or replayed: every call is a read-only GET, and a redirect is
// refused rather than followed, because a redirect means this is not the fixture's route.
//
// The evidence is categorical - status, whether it was a redirect - and never the base URL, which carries the
// fixture's random prefix.
export async function waitForReady(base, {path = '/qual-ready', tries = 30, delayMs = 2000, sleep, fetchImpl = fetch} = {}) {
  const pause = sleep ?? (ms => new Promise(resolve => setTimeout(resolve, ms)));
  let last = 'none';
  for (let n = 0; n < tries; n++) {
    let res;
    try { res = await fetchImpl(base + path, {redirect: 'manual'}); }
    catch (e) { last = 'threw ' + (e?.message ?? e); }
    if (res) {
      let text = '';
      try { text = await res.text(); } catch { /* a body that cannot be read is simply not ready */ }
      const redirect = res.status >= 300 && res.status < 400;
      last = 'status=' + res.status + (redirect ? ' redirect' : '');
      if (redirect) throw Error('Synthetic Worker readiness redirected;' + last);
      if (res.status === 200) {
        let ready = false;
        try { ready = JSON.parse(text).ready === true; } catch { ready = false; }
        if (ready) return;
      }
    }
    if (n < tries - 1) await pause(delayMs);
  }
  throw Error('Synthetic Worker readiness timed out;' + last);
}
