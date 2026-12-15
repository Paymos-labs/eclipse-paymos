# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `eclipse-paymos`, please email **security@paymos.io** with reproduction steps. Please do not open a public GitHub issue for undisclosed security vulnerabilities.

## Security Architecture

- **Encrypted Credential Storage:** API keys, API signing secrets, and webhook signing secrets are stored exclusively inside Eclipse Equinox Secure Storage (`org.eclipse.equinox.security.storage.ISecurePreferences`, encrypted at rest) and are never persisted to plaintext `.prefs` files.
- **Strict Prefix Validation & Redaction:** Merchant API keys are strictly validated against `pk_live_*`, `pk_test_*`, `rk_live_*`, and `rk_test_*`. Public widget keys (`wgt_*`) and ASCII control characters are rejected. Active secrets, `HMAC-SHA256` authorization headers, and Paymos secret prefixes are redacted from error summaries, logs, and UI output.
- **Hardened Transport:** `PaymosClient` targets `https://api.paymos.io` over TLS 1.2+ with HTTPS hostname verification, disables HTTP redirects (`HttpClient.Redirect.NEVER`) so signed `Authorization` headers cannot leak across origins, bounds streaming HTTP response bodies to 2 MiB, and executes all network I/O on background Eclipse `Job` threads off the SWT UI thread.
- **Strict Checkout URL Allowlist:** Hosted checkout `payment_url` links returned by the API are validated strictly before enabling browser launch: `https://` scheme only, `paymos.io` or `*.paymos.io` host only, no embedded credentials, no explicit ports, no `%25` multi-encoding or encoded control characters, and no raw or percent-encoded path traversal.
- **Fail-Closed Offline Webhook Verification:** `WebhookVerifier` validates `X-Webhook-Signature` against exact raw UTF-8 body bytes using constant-time `MessageDigest.isEqual`, supports dual-`v1=` header rotation and multi-secret rotation, enforces a 1 MiB payload cap and overflow-safe 300-second default replay tolerance, and never echoes secrets.
