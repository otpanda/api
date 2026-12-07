// One structured console line per request. Built only from fields that cannot hold a secret:
// the route (fixed names only), method, status, a coarse client kind, an auth outcome derived
// from the status and from whether a bearer header was present, a fixed reason code taken from our
// own error body, and the duration. Never reads or logs tokens, codes, bodies, emails, IPs, user agents
// or device/credential ids. Origin is mapped to a fixed label, never copied.
const APP = 'https://otpanda.github.io';
const SAFE_ROUTE = /^\/(?:auth|v1|sources)(?:\/[a-z0-9-]{1,40}){1,5}$/;
const SAFE_CODE = /^[A-Za-z0-9_:-]{1,60}$/;
const SKIP = new Set(['/health', '/ready']);

export function clientKind(headers) {
  const origin = headers.get('origin');
  if (origin === null) return 'no_origin';
  if (origin === APP) return 'web';
  if (/^(chrome|moz)-extension:\/\/[a-z0-9-]+$/.test(origin)) return 'extension';
  return 'other_origin';
}

export function authOutcome({ kind, status, hasBearer, reason }) {
  if (status === 403 && kind === 'other_origin') return 'origin_refused';
  if (status === 401) return hasBearer ? 'bad_token_or_kind_mismatch' : 'no_token';
  if (status === 403 && reason === 'reauthenticate') return 'reauthenticate';
  if (status === 403) return 'forbidden';
  return hasBearer ? 'bearer_accepted_or_not_checked' : 'none';
}

async function reasonOf(response) {
  if (response.status < 400) return undefined;
  const type = response.headers.get('content-type') ?? '';
  if (!type.includes('json')) return 'non_json_' + response.status;
  try {
    const text = (await response.clone().text()).slice(0, 2048);
    const body = JSON.parse(text);
    const error = typeof body?.error === 'string' && SAFE_CODE.test(body.error) ? body.error : undefined;
    const code = typeof body?.code === 'string' && SAFE_CODE.test(body.code) ? body.code : undefined;
    return code ? (error ? error + '/' + code : code) : (error ?? 'unspecified');
  } catch { return 'unreadable_body'; }
}

export async function logRequest(request, run, { log = line => console.log(line), now = () => Date.now() } = {}) {
  const started = now();
  const url = new URL(request.url);
  const kind = clientKind(request.headers);
  const hasBearer = /^Bearer\s+\S/i.test(request.headers.get('authorization') ?? '');
  let response, thrown;
  try { response = await run(); } catch (error) { thrown = error; }
  if (!SKIP.has(url.pathname)) {
    try {
      const status = thrown ? 500 : response.status;
      const reason = thrown ? 'unhandled:' + String(thrown?.name ?? 'Error').replace(/[^A-Za-z0-9_]/g, '').slice(0, 40) : await reasonOf(response);
      const route = status === 404 || !SAFE_ROUTE.test(url.pathname) ? 'unmatched' : url.pathname;
      log(JSON.stringify({ req: route, method: request.method, status, client: kind, gate: authOutcome({ kind, status, hasBearer, reason }), ...(reason ? { reason } : {}), ms: now() - started }));
    } catch { /* logging must never change a response */ }
  }
  if (thrown) throw thrown;
  return response;
}
