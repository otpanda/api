# Reading OTPanda production logs

Short runbook. No secrets live here.

## What is logged
- Workers Logs is on for the `otpanda-api` Worker (see `observability` in `wrangler.jsonc`). Free plan: 0.5 GB of log data per day, no charge. Over that, new events are not stored until 00:00 UTC.
- Only our own `console.*` lines are stored. Invocation logs are off, so request URLs, headers, query strings and cookies are never stored. Keep it that way: never log tokens, codes, session values or request bodies.
- Every request writes one JSON line (`src/request-log.js`, except `/health` and `/ready`): `{"req":"<route>","method":"POST","status":403,"client":"web","gate":"forbidden","reason":"forbidden","ms":12}`.
  - `req` is the fixed route path, or `unmatched` for any 404 or unrecognised path (the path itself is never stored).
  - `client` is `web`, `extension`, `no_origin` (Android and desktop send no Origin header) or `other_origin`.
  - `gate` is the auth outcome (named `gate` because the Cloudflare dashboard masks any field called `auth` as `********`): `none`, `bearer_accepted_or_not_checked`, `no_token` (401, no bearer), `bad_token_or_kind_mismatch` (401, bearer sent), `origin_refused`, `forbidden` or `reauthenticate`. It is derived from the status and the presence of a bearer header; the token itself is never read.
  - `reason` appears on every 4xx/5xx: our own error code (`error`, or `error/code` when a phase code exists), `non_json_<status>`, or `unhandled:<ErrorName>` for an exception (status 500).
  - Never logged: tokens, codes, seeds, request or response bodies, emails, IP addresses, user agents, device or credential ids, query strings. There is no per-user id in the line.
  - Size: about 150 bytes a line, so the free 0.5 GB/day cap holds up to roughly 3 million requests a day.
  - To find one request that failed: search the Events page for the route (for example `/v1/manage/sharing`) or for `"status":4`, and match the time.
- Failures in the organization save (`PUT /v1/manage/organization`) log one JSON line: `{"organization":"<phase>","failed":true,"error":"<ErrorName>","message":"<first 200 chars>"}`. The client sees a 500 with `{"error":"server_error","code":"<phase>:<ErrorName>"}`.

## How to read them
1. Open the Cloudflare dashboard as the account owner: https://dash.cloudflare.com/ and choose Continue with Google for the account that owns the Worker. The dashboard path is Workers & Pages > otpanda-api > Observability > Events. Set the time range, then search for the text you want (for example `organization`).
2. Logs written before the setting was on do not exist. Ask for one fresh attempt, then read it.
3. From the agent: use the cloud browser, config that already holds the saved Cloudflare profile, click "Continue as ... using Google". A password-only sign-in does not work (the account uses Google sign-in, and Google asks for a phone code when the saved session is missing).
4. The dashboard's "Real-time logs" page (the Live button) did not show any events on 2026-12-03, even for a request sent to the Worker at the same moment. Do not rely on it. A Wrangler token for `wrangler tail` is not needed and the production deploy token is not used for reading logs.

## Changing it
`observability` in `wrangler.jsonc` is the source of truth. Changing it in the dashboard only lasts until the next deploy. A deploy happens only when an API release is published.
