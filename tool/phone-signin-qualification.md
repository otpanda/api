# Joined phone browser qualification

These opt-in checks require a sibling app checkout and Chromium installed through Playwright. They use synthetic credentials, the real outer Worker and local workerd D1. The realhub check also uses the actual local Durable Object. They do not use production accounts or prove deployed CPU limits.

Set `OTPANDA_CLIENT_SOURCE` to the app checkout and `OTPANDA_PLAYWRIGHT_MODULE` to the installed Playwright module entry point. Run `node --test tool/phone-signin-browser-outer-check.mjs` and `node --test tool/phone-signin-realhub-check.mjs` with those variables. The latter supports the documented environment switches in its source for compiled-client and failure-recovery scenarios. These external prerequisites are deliberately separate from the standalone API test suite.
