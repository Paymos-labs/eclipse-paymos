package io.paymos.eclipse.core;

import java.math.BigDecimal;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Canonical Paymos product, wire-protocol, asset, network, fiat currency, webhook event,
 * and documentation constants.
 */
public final class PaymosConstants {

    /** Single shared Merchant API host for both Production and Sandbox (selected by API key prefix). */
    public static final String DEFAULT_API_BASE_URL = "https://api.paymos.io";

    /** Canonical hosted checkout URL prefix ({@code https://checkout.paymos.io/invoice/{id}}). */
    public static final String HOSTED_CHECKOUT_PREFIX = "https://checkout.paymos.io/invoice/";

    /** Merchant Dashboard URL. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Official remote OAuth 2.1 Streamable HTTP Merchant MCP endpoint. */
    public static final String REMOTE_MCP_URL = "https://app.paymos.io/connect/merchant-mcp";

    /** Canonical webhook signature HTTP header. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Canonical request timestamp HTTP header. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical Authorization header scheme prefix. */
    public static final String AUTH_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Bundle and plugin version. */
    public static final String PLUGIN_VERSION = "1.0.0";

    /** Canonical User-Agent header sent by the Eclipse Merchant API client. */
    public static final String USER_AGENT = "paymos-eclipse/" + PLUGIN_VERSION;

    private static final Pattern CANONICAL_DECIMAL_PATTERN =
            Pattern.compile("\\A(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?\\z");

    /** Summary of the canonical custodial model and fee schedule. */
    public static final String PRODUCT_SUMMARY =
            "Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset. "
                    + "Accepts 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet deposit "
                    + "networks (11 withdrawal networks; NEAR and SUI are deposit-only), with invoicing in 45 ISO 4217 "
                    + "fiat currencies or crypto. Standard incoming processing fee is 1.0% per settled transfer "
                    + "(configurable 0-100% payer pass-through; reduced down to 0.3% on request for high-volume "
                    + "merchants), and 0% Paymos withdrawal commission (disclosed subsidised network fee only).";

    /** Supported Paymos crypto settlement asset metadata. */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /** Supported Paymos mainnet network metadata. */
    public record SupportedNetwork(String code, String displayName, boolean depositsEnabled, boolean withdrawalsEnabled) {
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }

        /** Human-readable withdrawal capability label. */
        public String withdrawalLabel() {
            return withdrawalsEnabled ? "Enabled" : "Deposit-only";
        }
    }

    /** Canonical Paymos webhook event type metadata. */
    public record WebhookEventType(String name, String category, boolean terminal, String description) {
        public WebhookEventType {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /** Verified live Paymos documentation link. */
    public record DocLink(String title, String url, String summary) {
        public DocLink {
            Objects.requireNonNull(title, "title");
            Objects.requireNonNull(url, "url");
            Objects.requireNonNull(summary, "summary");
        }
    }

    /**
     * All 5 supported settlement assets: 4 stablecoins (USDT, USDC, USD1, DAI; 2 invoice decimals)
     * and 1 gold-backed asset (XAUT; 6 invoice decimals).
     */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed token)")
    );

    /**
     * All 13 mainnet deposit networks (11 withdrawal networks; NEAR and SUI are deposit-only).
     */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", true, true),
            new SupportedNetwork("ERC20", "Ethereum", true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", true, true),
            new SupportedNetwork("POLYGON", "Polygon", true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", true, true),
            new SupportedNetwork("BASE", "Base", true, true),
            new SupportedNetwork("TON", "TON", true, true),
            new SupportedNetwork("AVAX", "Avalanche", true, true),
            new SupportedNetwork("SOL", "Solana", true, true),
            new SupportedNetwork("NEAR", "NEAR", true, false),
            new SupportedNetwork("SUI", "Sui", true, false),
            new SupportedNetwork("PLASMA", "Plasma", true, true)
    );

    /**
     * All 45 supported ISO 4217 fiat invoicing currencies mapped to minor-unit decimal precision.
     */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    /** Lookup map from uppercase crypto asset code to invoice decimal precision. */
    public static final Map<String, Integer> CRYPTO_DECIMALS;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);

        Map<String, Integer> cryptos = new LinkedHashMap<>();
        for (SupportedAsset asset : SUPPORTED_ASSETS) {
            cryptos.put(asset.symbol(), asset.invoiceDecimals());
        }
        CRYPTO_DECIMALS = Collections.unmodifiableMap(cryptos);
    }

    /**
     * All 18 canonical Paymos webhook event types (9 invoice, 6 withdrawal, 3 payment channel).
     */
    public static final List<WebhookEventType> WEBHOOK_EVENT_TYPES = List.of(
            new WebhookEventType("invoice.awaiting_payment", "Invoice", false,
                    "Deep reorg removed counted transfers and the invoice regressed to awaiting payment"),
            new WebhookEventType("invoice.confirming", "Invoice", false,
                    "Payment detected on-chain and waiting for required blockchain finality"),
            new WebhookEventType("invoice.underpaid_waiting", "Invoice", false,
                    "Received amount is below expected amount and the invoice still accepts payment"),
            new WebhookEventType("invoice.paid", "Invoice", true,
                    "Expected invoice amount was paid and credited"),
            new WebhookEventType("invoice.paid_over", "Invoice", true,
                    "More than expected amount was paid; full received amount is credited"),
            new WebhookEventType("invoice.underpaid", "Invoice", true,
                    "Invoice reached a final underpaid state"),
            new WebhookEventType("invoice.expired", "Invoice", true,
                    "Invoice expired without a qualifying payment"),
            new WebhookEventType("invoice.cancelled", "Invoice", true,
                    "Merchant cancelled the invoice"),
            new WebhookEventType("invoice.paid_late", "Invoice", false,
                    "Additive note: off-invoice funds crossed invoice total after terminal close"),
            new WebhookEventType("withdrawal.created", "Withdrawal", false,
                    "Withdrawal was accepted and created"),
            new WebhookEventType("withdrawal.processing", "Withdrawal", false,
                    "Outgoing transaction observed on-chain with transaction hash"),
            new WebhookEventType("withdrawal.completed", "Withdrawal", true,
                    "Outgoing transaction completed on-chain"),
            new WebhookEventType("withdrawal.failed", "Withdrawal", true,
                    "Withdrawal failed and reserved funds returned to available balance"),
            new WebhookEventType("withdrawal.cancelled", "Withdrawal", true,
                    "Withdrawal was cancelled before completion"),
            new WebhookEventType("withdrawal.completion_rewound", "Withdrawal", false,
                    "Chain reorg rewound completion; withdrawal returned to signed state"),
            new WebhookEventType("payment_channel.deposit.confirming", "Payment channel", false,
                    "Deposit arrived at a channel address and is waiting for blockchain finality"),
            new WebhookEventType("payment_channel.deposit.reorged", "Payment channel", false,
                    "Chain reorganization dropped the deposit transaction"),
            new WebhookEventType("payment_channel.deposit.confirmed", "Payment channel", true,
                    "Channel deposit settled and net amount credited to balance")
    );

    /** Verified live Paymos documentation and product URLs. */
    public static final List<DocLink> DOC_LINKS = List.of(
            new DocLink("Paymos Home", "https://paymos.io", "Custodial crypto payment processor overview"),
            new DocLink("API Overview", "https://paymos.io/docs/overview", "Merchant API architecture, signing, and quickstart"),
            new DocLink("Server SDKs", "https://paymos.io/docs/server-sdks", "Official Paymos server SDK catalog"),
            new DocLink("Webhooks Overview", "https://paymos.io/docs/webhooks", "Signed webhook integration flow and delivery rules"),
            new DocLink("Verify Webhooks", "https://paymos.io/docs/webhooks/verify", "X-Webhook-Signature HMAC-SHA256 verification guide"),
            new DocLink("Supported Currencies", "https://paymos.io/docs/supported-currencies", "4 stablecoins, gold-backed XAUT, 13 deposit networks, 45 fiat currencies"),
            new DocLink("Sandbox Testing", "https://paymos.io/docs/testing", "Testing invoices, deposits, refunds, and payouts with pk_test_ / rk_test_ keys"),
            new DocLink("Merchant MCP", "https://paymos.io/docs/mcp", "Remote OAuth 2.1 Streamable HTTP Merchant MCP server"),
            new DocLink("Error Codes", "https://paymos.io/docs/errors/codes", "RFC 9457 Problem Details catalog"),
            new DocLink("Pricing", "https://paymos.io/pricing", "1.0% standard incoming fee (down to 0.3% on request), 0% Paymos withdrawal commission"),
            new DocLink("Privacy Policy", "https://paymos.io/privacy", "Paymos data protection and privacy notice"),
            new DocLink("Terms of Service", "https://paymos.io/terms", "Paymos merchant terms of service")
    );

    private PaymosConstants() {
    }

    /**
     * Returns the maximum allowed invoice decimal places for any supported settlement crypto asset
     * or ISO 4217 fiat pricing currency, or {@code -1} if unsupported.
     *
     * @param currencyCode uppercase or mixed-case currency symbol (e.g. {@code USD}, {@code JPY}, {@code KWD}, {@code USDT}, {@code XAUT})
     * @return {@code 0}, {@code 2}, {@code 3}, or {@code 6}, or {@code -1} when not supported
     */
    public static int expectedInvoiceDecimals(String currencyCode) {
        if (currencyCode == null || currencyCode.isBlank()) {
            return -1;
        }
        String normalized = currencyCode.trim().toUpperCase(Locale.ROOT);
        Integer crypto = CRYPTO_DECIMALS.get(normalized);
        if (crypto != null) {
            return crypto;
        }
        Integer fiat = FIAT_CURRENCIES.get(normalized);
        return fiat != null ? fiat : -1;
    }

    /**
     * Returns whether {@code currencyCode} is one of Paymos's 5 settlement crypto assets or 45 fiat currencies.
     */
    public static boolean isSupportedInvoiceCurrency(String currencyCode) {
        return expectedInvoiceDecimals(currencyCode) >= 0;
    }

    /**
     * Validates an invoice amount string against the exact minor-unit decimal precision of a
     * supported Paymos crypto asset or ISO 4217 fiat pricing currency.
     *
     * @param amount decimal amount string (e.g. {@code "47.00"}, {@code "1000"}, {@code "0.015000"})
     * @param currencyCode currency code (e.g. {@code "USD"}, {@code "JPY"}, {@code "KWD"}, {@code "USDT"}, {@code "XAUT"})
     * @return trimmed normalized amount string
     * @throws IllegalArgumentException if currency is unsupported or amount is non-positive/malformed/over-precise
     */
    public static String validateInvoiceAmount(String amount, String currencyCode) {
        int maxDecimals = expectedInvoiceDecimals(currencyCode);
        if (maxDecimals < 0) {
            throw new IllegalArgumentException(
                    "Unsupported invoice currency '" + (currencyCode == null ? "" : currencyCode.trim())
                            + "'. Use one of the 5 crypto assets (USDT, USDC, USD1, DAI, XAUT) or 45 supported ISO 4217 fiat currencies.");
        }
        if (amount == null || amount.isBlank()) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        String trimmed = amount.trim();
        if (trimmed.length() > 32) {
            throw new IllegalArgumentException("Invoice amount exceeds maximum length.");
        }
        if (!CANONICAL_DECIMAL_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    "Invoice amount must be a canonical positive decimal without leading zeros.");
        }
        int dotIdx = trimmed.indexOf('.');
        if (dotIdx >= 0) {
            int fractionalDigits = trimmed.length() - dotIdx - 1;
            if (maxDecimals == 0) {
                throw new IllegalArgumentException(
                        "Currency " + currencyCode.trim().toUpperCase(Locale.ROOT)
                                + " uses 0 decimal places and must be a whole integer amount.");
            }
            if (fractionalDigits > maxDecimals) {
                throw new IllegalArgumentException(
                        "Currency " + currencyCode.trim().toUpperCase(Locale.ROOT)
                                + " supports at most " + maxDecimals + " decimal places.");
            }
        }
        BigDecimal numeric = new BigDecimal(trimmed);
        if (numeric.compareTo(BigDecimal.ZERO) <= 0) {
            throw new IllegalArgumentException("Invoice amount must be greater than zero.");
        }
        return trimmed;
    }

    /**
     * Returns whether the given event type string is one of Paymos's 18 canonical webhook event types.
     */
    public static boolean isKnownWebhookEventType(String eventType) {
        if (eventType == null || eventType.isBlank()) {
            return false;
        }
        for (WebhookEventType type : WEBHOOK_EVENT_TYPES) {
            if (type.name().equals(eventType)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Builds the canonical remote MCP client configuration JSON snippet for {@value #REMOTE_MCP_URL}.
     */
    public static String remoteMcpConfigJson() {
        Map<String, Object> server = new LinkedHashMap<>();
        server.put("type", "http");
        server.put("url", REMOTE_MCP_URL);
        Map<String, Object> servers = new LinkedHashMap<>();
        servers.put("paymos", server);
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("mcpServers", servers);
        return MiniJson.prettyPrint(root);
    }
}
