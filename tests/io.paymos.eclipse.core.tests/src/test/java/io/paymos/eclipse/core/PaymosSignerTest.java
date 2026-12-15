package io.paymos.eclipse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Input validation regression tests for {@link PaymosSigner} and {@link SecretRedactor}.
 */
class PaymosSignerTest {

    @Test
    void authorizationHeaderRejectsInvalidOrMalformedApiKeys() {
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                null, "sk_test_secret", "1700000000", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "pk_test_key:injected", "sk_test_secret", "1700000000", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "pk_test_key\r\nX-Injected: 1", "sk_test_secret", "1700000000", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.authorizationHeader(
                "wgt_public_key", "sk_test_secret", "1700000000", "GET", "/v1/time", "", ""));
    }

    @Test
    void signRejectsNullCanonicalString() {
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.sign("sk_test_secret", null));
    }

    @Test
    void stringToSignValidatesTimestampPathAndQuery() {
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("not-a-number", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("-1700000000", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("01700000000", "GET", "/v1/time", "", ""));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/invoices?limit=1", "", ""));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/invoices#frag", "", ""));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/invoices", "limit=1", ""));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/invoices", "?limit=1#frag", ""));

        assertEquals(
                "0\nGET\n/v1/time\n\n",
                PaymosSigner.stringToSign("0", "get", "/v1/time", "", "")
        );
    }

    @Test
    void buildQueryRejectsNullAndBlankKeysWithoutNpe() {
        Map<String, Object> withNullKey = new HashMap<>();
        withNullKey.put(null, "1");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(withNullKey));

        Map<String, Object> withBlankKey = new HashMap<>();
        withBlankKey.put("   ", "1");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(withBlankKey));
    }

    @Test
    void redactsMixedCaseAuthorizationHeaderAndSecretPrefixes() {
        String redacted = SecretRedactor.redact(
                "Authorization: hmac-sha256 pk_test_key:abc123== secret=sk_test_123456 whsec_abcdef");
        assertTrue(redacted.contains("HMAC-SHA256 [REDACTED]"));
        assertTrue(!redacted.contains("abc123=="));
        assertTrue(!redacted.contains("sk_test_123456"));
        assertTrue(!redacted.contains("whsec_abcdef"));
    }
}
