# Paymos Crypto Payments for Eclipse IDE

Official Eclipse IDE plugin and p2 Update Site (`io.paymos.eclipse.feature`) for [Paymos](https://paymos.io), a custodial crypto payment processor with unified double-entry merchant balances per asset accepting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (**11 withdrawal networks**; `NEAR` and `SUI` are deposit-only).

## Features

Open **Window -> Show View -> Other... -> Paymos -> Paymos Crypto Payments** and configure credentials in **Window -> Preferences -> Paymos Crypto Payments**:

1. **Connectivity & Balances**
   - Connects strictly over TLS 1.2+ HTTPS to the single shared Paymos Merchant API host `https://api.paymos.io` (Production vs Sandbox is selected automatically by API key prefix: `pk_live_*` / `pk_test_*` for Payment operations, `rk_live_*` / `rk_test_*` for Payout operations).
   - Signs every request using canonical `HMAC-SHA256` (`Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp`), with redirects disabled (`HttpClient.Redirect.NEVER`), 2 MiB response cap, and RFC 9457 `ProblemDetails` parsing.
   - Runs `GET /v1/time` (measuring local clock skew against `server_time`) and `GET /v1/balances` on background Eclipse `Job` threads so the SWT UI never blocks.
2. **Invoice Workflows**
   - Create Sandbox or Live invoices (`POST /v1/invoices`) with local currency & minor-unit decimal validation across all 5 crypto assets (`USDT`, `USDC`, `USD1`, `DAI` at 2 decimals; gold-backed `XAUT` at 6 decimals) and 45 ISO 4217 fiat currencies (`0`, `2`, or `3` decimals).
   - Displays and launches hosted checkout URLs (`https://checkout.paymos.io/invoice/{id}`) strictly after `https://paymos.io` / `https://*.paymos.io` allowlist verification.
   - List (`GET /v1/invoices` with RFC 3986 sorted filters), inspect (`GET /v1/invoices/{id}`), and cancel (`POST /v1/invoices/{id}/cancel`) invoices directly from Eclipse.
3. **Offline Webhook Signature Verifier**
   - Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`) completely offline against exact raw UTF-8 body bytes using constant-time `MessageDigest.isEqual`.
   - Supports dual-`v1=` header rotation, dual-secret rotation, configurable replay tolerance (default `300s`), local test-header generation, and parsed Paymos event envelope inspection across all 18 canonical webhook event types.
4. **Encrypted Credential Storage**
   - Persists API keys, API secrets, and webhook signing secrets exclusively inside Eclipse Equinox Secure Storage (`ISecurePreferences`), never in plaintext `.prefs` files.
5. **Canonical Reference & Remote MCP**
   - Built-in reference for all 5 settlement assets, 13 deposit / 11 withdrawal networks, 45 fiat currencies, 18 canonical webhook events, one-click Remote MCP JSON (`https://app.paymos.io/connect/merchant-mcp`), and verified Paymos documentation links.

## Compatibility

- **Eclipse IDE:** Eclipse Platform 2024-03 (4.31) through 2024-12+ (and newer 4.x releases).
- **Java:** Java 17 or newer (`Bundle-RequiredExecutionEnvironment: JavaSE-17`).
- **Zero Third-Party Runtime Dependencies:** Built exclusively on the Java 17 standard library (`java.net.http`, `javax.crypto`, etc.) and standard Eclipse Platform bundles (`org.eclipse.ui`, `org.eclipse.core.runtime`, `org.eclipse.equinox.security`).

## Installation

### Option 1: Eclipse Marketplace
1. Open **Help -> Eclipse Marketplace...** in Eclipse IDE.
2. Search for **Paymos Crypto Payments** and click **Install**.

### Option 2: Eclipse p2 Update Site
1. Open **Help -> Install New Software...** in Eclipse IDE.
2. Enter the update site URL:
   ```text
   https://paymos-labs.github.io/eclipse-paymos/
   ```
3. Check **Paymos Crypto Payments** and complete the installation wizard.

### Option 3: Offline Zipped p2 Archive
1. Download `io.paymos.eclipse.repository-1.0.0.zip` from GitHub Releases.
2. In Eclipse IDE, open **Help -> Install New Software... -> Add... -> Archive...** and select the downloaded ZIP file.

## Build & Verify

```bash
mvn -B -ntp verify
```

Outputs:
- OSGi core bundle: `bundles/io.paymos.eclipse.core/target/io.paymos.eclipse.core-1.0.0.jar`
- OSGi UI bundle: `bundles/io.paymos.eclipse.ui/target/io.paymos.eclipse.ui-1.0.0.jar`
- Eclipse feature: `features/io.paymos.eclipse.feature/target/io.paymos.eclipse.feature-1.0.0.jar`
- Eclipse p2 Update Site: `releng/io.paymos.eclipse.repository/target/repository/` (`content.jar`, `artifacts.jar`, `plugins/`, `features/`)
- Offline p2 archive: `releng/io.paymos.eclipse.repository/target/io.paymos.eclipse.repository-1.0.0.zip`
- JUnit 5 test suite: `tests/io.paymos.eclipse.core.tests/` (all 20/20 canonical Paymos signing & webhook vectors, loopback HTTP client hardening tests, webhook edge cases, JSON parser bounds, product constants, and manifest/XML/p2 validation)

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset:
- **Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Invoicing:** 45 ISO 4217 fiat pricing currencies (exact `0`/`2`/`3` decimal minor-unit precision) or crypto.
- **Fees:** 1.0% standard incoming processing fee (configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only).

## Documentation

- [Paymos Home](https://paymos.io)
- [API Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Verify Webhooks](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Merchant MCP](https://paymos.io/docs/mcp)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## License

MIT — see [LICENSE](LICENSE).
