package io.paymos.eclipse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Verifies canonical Paymos product truth constants in {@link PaymosConstants}:
 * 5 settlement assets (4 stablecoins + gold-backed XAUT), 13 deposit / 11 withdrawal networks,
 * 45 ISO 4217 fiat currencies with exact minor-unit precision, and 18 webhook event types.
 */
class PaymosConstantsTest {

    @Test
    void settlementAssetsMatchCanon() {
        assertEquals(5, PaymosConstants.SUPPORTED_ASSETS.size());
        long stablecoins = PaymosConstants.SUPPORTED_ASSETS.stream()
                .filter(a -> "Stablecoin".equals(a.category()))
                .count();
        assertEquals(4, stablecoins);

        assertEquals(2, PaymosConstants.expectedInvoiceDecimals("USDT"));
        assertEquals(2, PaymosConstants.expectedInvoiceDecimals("USDC"));
        assertEquals(2, PaymosConstants.expectedInvoiceDecimals("USD1"));
        assertEquals(2, PaymosConstants.expectedInvoiceDecimals("DAI"));
        assertEquals(6, PaymosConstants.expectedInvoiceDecimals("XAUT"));

        PaymosConstants.SupportedAsset xaut = PaymosConstants.SUPPORTED_ASSETS.stream()
                .filter(a -> "XAUT".equals(a.symbol()))
                .findFirst()
                .orElseThrow();
        assertEquals("Gold-backed asset", xaut.category());
    }

    @Test
    void networksMatch13DepositAnd11WithdrawalCanon() {
        assertEquals(13, PaymosConstants.SUPPORTED_NETWORKS.size());
        long depositCount = PaymosConstants.SUPPORTED_NETWORKS.stream()
                .filter(PaymosConstants.SupportedNetwork::depositsEnabled)
                .count();
        long withdrawalCount = PaymosConstants.SUPPORTED_NETWORKS.stream()
                .filter(PaymosConstants.SupportedNetwork::withdrawalsEnabled)
                .count();
        assertEquals(13, depositCount);
        assertEquals(11, withdrawalCount);

        Set<String> depositOnly = new HashSet<>();
        for (PaymosConstants.SupportedNetwork net : PaymosConstants.SUPPORTED_NETWORKS) {
            if (!net.withdrawalsEnabled()) {
                depositOnly.add(net.code());
                assertEquals("Deposit-only", net.withdrawalLabel());
            } else {
                assertEquals("Enabled", net.withdrawalLabel());
            }
        }
        assertEquals(Set.of("NEAR", "SUI"), depositOnly);
    }

    @Test
    void fiatCurrenciesMatchExact45Iso4217MinorUnits() {
        assertEquals(45, PaymosConstants.FIAT_CURRENCIES.size());
        Set<String> zeroDec = new HashSet<>();
        Set<String> threeDec = new HashSet<>();
        int twoDecCount = 0;

        for (Map.Entry<String, Integer> entry : PaymosConstants.FIAT_CURRENCIES.entrySet()) {
            int d = entry.getValue();
            if (d == 0) {
                zeroDec.add(entry.getKey());
            } else if (d == 3) {
                threeDec.add(entry.getKey());
            } else if (d == 2) {
                twoDecCount++;
            } else {
                throw new AssertionError("Unexpected decimal precision " + d + " for " + entry.getKey());
            }
        }

        assertEquals(Set.of("JPY", "KRW", "VND", "CLP"), zeroDec);
        assertEquals(Set.of("BHD", "KWD"), threeDec);
        assertEquals(39, twoDecCount);

        assertEquals("1000", PaymosConstants.validateInvoiceAmount("1000", "JPY"));
        assertEquals("12.345", PaymosConstants.validateInvoiceAmount("12.345", "KWD"));
        assertEquals("47.00", PaymosConstants.validateInvoiceAmount("47.00", "USD"));
        assertEquals("0.50", PaymosConstants.validateInvoiceAmount("0.50", "USD"));
        assertEquals("0.000001", PaymosConstants.validateInvoiceAmount("0.000001", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("010.00", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("00.50", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("01", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("1000.0", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("12.3456", "KWD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("12.345", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("-5.00", "USD"));
        assertFalse(PaymosConstants.isSupportedInvoiceCurrency("BTC"));
    }

    @Test
    void webhookEventTypesMatchAll18CanonicalEvents() {
        assertEquals(18, PaymosConstants.WEBHOOK_EVENT_TYPES.size());
        Set<String> names = new HashSet<>();
        long invoiceCount = 0;
        long withdrawalCount = 0;
        long channelCount = 0;

        for (PaymosConstants.WebhookEventType ev : PaymosConstants.WEBHOOK_EVENT_TYPES) {
            assertTrue(names.add(ev.name()), () -> "Duplicate webhook event: " + ev.name());
            assertTrue(PaymosConstants.isKnownWebhookEventType(ev.name()));
            if ("Invoice".equals(ev.category())) {
                invoiceCount++;
            } else if ("Withdrawal".equals(ev.category())) {
                withdrawalCount++;
            } else if ("Payment channel".equals(ev.category())) {
                channelCount++;
            }
        }

        assertEquals(9, invoiceCount);
        assertEquals(6, withdrawalCount);
        assertEquals(3, channelCount);
        assertTrue(names.contains("invoice.paid_late"));
        assertTrue(names.contains("withdrawal.completion_rewound"));
        assertTrue(names.contains("payment_channel.deposit.reorged"));
        assertFalse(PaymosConstants.isKnownWebhookEventType("invoice.unknown"));
    }

    @Test
    void docLinksAndRemoteMcpSnippetAreValid() {
        assertEquals("https://api.paymos.io", PaymosConstants.DEFAULT_API_BASE_URL);
        assertEquals("https://checkout.paymos.io/invoice/", PaymosConstants.HOSTED_CHECKOUT_PREFIX);
        assertFalse(PaymosConstants.DOC_LINKS.isEmpty());
        for (PaymosConstants.DocLink link : PaymosConstants.DOC_LINKS) {
            assertNotNull(SecretRedactor.validatePaymosHttpsUrl(link.url()));
        }

        Map<String, Object> mcp = MiniJson.parseObject(PaymosConstants.remoteMcpConfigJson());
        assertEquals(
                PaymosConstants.REMOTE_MCP_URL,
                MiniJson.getPath(mcp, "mcpServers", "paymos", "url")
        );
    }
}
