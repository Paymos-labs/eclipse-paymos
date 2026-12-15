package io.paymos.eclipse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;

/**
 * Comprehensive unit tests for {@link WebhookVerifier} covering dual-v1 rotation, dual-secret
 * rotation, replay tolerance boundaries, malformed header rejections, multibyte UTF-8 bodies,
 * payload bounds, envelope validation, and non-echoing secret handling.
 */
class WebhookVerifierTest {

    private static final String SAMPLE_BODY =
            "{\"event_id\":\"evt_test_1\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\"}}";

    @Test
    void supportsDualSecretAndDualV1Rotation() {
        byte[] raw = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String oldSecret = "whsec_old_rotation_secret";
        String newSecret = "whsec_new_rotation_secret";

        String rotatedHeader = WebhookVerifier.generateRotatedHeader(oldSecret, newSecret, raw, 1700000000L);

        WebhookVerifier.VerificationResult matchedSecondSecret = WebhookVerifier.verify(
                List.of("whsec_unused_first", newSecret),
                rotatedHeader,
                raw,
                1700000000L,
                300L
        );
        assertTrue(matchedSecondSecret.valid());
        assertEquals(1, matchedSecondSecret.matchedSecretIndex());
        assertEquals(1, matchedSecondSecret.matchedSignatureIndex());
        assertNotNull(matchedSecondSecret.event());
        assertEquals("evt_test_1", matchedSecondSecret.event().eventId());
    }

    @Test
    void enforcesReplayWindowAndHandlesLongOverflowSafely() {
        byte[] raw = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String secret = "whsec_replay_test";
        String header = WebhookVerifier.generateHeader(secret, raw, 1700000000L);

        assertTrue(WebhookVerifier.verify(secret, header, raw, 1700000300L, 300L).valid());
        assertTrue(WebhookVerifier.verify(secret, header, raw, 1699999700L, 300L).valid());

        WebhookVerifier.VerificationResult tooOld =
                WebhookVerifier.verify(secret, header, raw, 1700000301L, 300L);
        assertFalse(tooOld.valid());
        assertEquals(WebhookVerifier.FailureReason.TIMESTAMP_SKEW, tooOld.reason());

        WebhookVerifier.VerificationResult tooFuture =
                WebhookVerifier.verify(secret, header, raw, 1699999699L, 300L);
        assertFalse(tooFuture.valid());
        assertEquals(WebhookVerifier.FailureReason.TIMESTAMP_SKEW, tooFuture.reason());

        WebhookVerifier.VerificationResult minLongSkew =
                WebhookVerifier.verify(secret, header, raw, Long.MIN_VALUE, 300L);
        assertFalse(minLongSkew.valid());
        assertEquals(WebhookVerifier.FailureReason.TIMESTAMP_SKEW, minLongSkew.reason());

        WebhookVerifier.VerificationResult maxLongSkew =
                WebhookVerifier.verify(secret, header, raw, Long.MAX_VALUE, 300L);
        assertFalse(maxLongSkew.valid());
        assertEquals(WebhookVerifier.FailureReason.TIMESTAMP_SKEW, maxLongSkew.reason());
    }

    @Test
    void verifiesUtf8MultibytePayloadsExactByteForByte() {
        String utf8Body = "{\"event_id\":\"evt_utf8\",\"event_type\":\"invoice.paid\",\"version\":1,"
                + "\"occurred_at\":1700000000,\"data\":{\"note\":\"Заказ №42 — 東京 🪙\"}}";
        byte[] raw = utf8Body.getBytes(StandardCharsets.UTF_8);
        String secret = "whsec_utf8_secret";
        String header = WebhookVerifier.generateHeader(secret, raw, 1700000000L);

        WebhookVerifier.VerificationResult valid =
                WebhookVerifier.verifyAndParseEnvelope(List.of(secret), header, raw, 1700000000L, 300L);
        assertTrue(valid.valid());
        assertEquals("Заказ №42 — 東京 🪙", MiniJson.getPath(valid.event().data(), "note"));

        // Modifying a single UTF-8 byte must fail verification.
        byte[] tampered = raw.clone();
        tampered[tampered.length - 3] ^= 0x01;
        WebhookVerifier.VerificationResult bad =
                WebhookVerifier.verify(secret, header, tampered, 1700000000L, 300L);
        assertFalse(bad.valid());
        assertEquals(WebhookVerifier.FailureReason.SIGNATURE_MISMATCH, bad.reason());
    }

    @Test
    void rejectsMalformedHeadersAndToleratesFutureVersionKeys() {
        byte[] raw = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String secret = "whsec_header_test";
        String validHeader = WebhookVerifier.generateHeader(secret, raw, 1700000000L);
        String validV1 = validHeader.substring(validHeader.indexOf("v1=") + 3);

        // Future version key alongside valid v1 is tolerated.
        WebhookVerifier.VerificationResult withV2 = WebhookVerifier.verify(
                secret, validHeader + ",v2=deadbeef", raw, 1700000000L, 300L);
        assertTrue(withV2.valid());

        List<String> malformed = List.of(
                "",
                "v1=" + validV1,
                "t=1700000000",
                "t=1700000000,t=1700000000,v1=" + validV1,
                "t=01700000000,v1=" + validV1,
                "t=1700000000,v1=" + validV1.toUpperCase(Locale.ROOT),
                "t=1700000000,v1=" + validV1.substring(0, 62),
                "t=1700000000,v1=" + validV1 + ",unknown=abcd",
                "t=1700000000,v1=" + validV1 + "\r\n",
                "t=1700000000,v1=" + validV1 + ","
        );
        for (String header : malformed) {
            WebhookVerifier.VerificationResult res =
                    WebhookVerifier.verify(secret, header, raw, 1700000000L, 300L);
            assertFalse(res.valid(), () -> "Expected malformed rejection for: " + header);
            assertEquals(WebhookVerifier.FailureReason.MALFORMED_HEADER, res.reason());
        }
    }

    @Test
    void rejectsEmptySecretOversizedPayloadAndInvalidEnvelopeWithoutEchoingSecret() {
        String secret = "whsec_never_echo_this_secret";
        byte[] raw = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String header = WebhookVerifier.generateHeader(secret, raw, 1700000000L);

        WebhookVerifier.VerificationResult emptySecret =
                WebhookVerifier.verify("", header, raw, 1700000000L, 300L);
        assertEquals(WebhookVerifier.FailureReason.EMPTY_SECRET, emptySecret.reason());

        byte[] oversized = new byte[WebhookVerifier.MAX_PAYLOAD_BYTES + 1];
        WebhookVerifier.VerificationResult tooLarge =
                WebhookVerifier.verify(secret, header, oversized, 1700000000L, 300L);
        assertEquals(WebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE, tooLarge.reason());

        WebhookVerifier.VerificationResult mismatch =
                WebhookVerifier.verify(secret, header, "{}".getBytes(StandardCharsets.UTF_8), 1700000000L, 300L);
        assertEquals(WebhookVerifier.FailureReason.SIGNATURE_MISMATCH, mismatch.reason());
        assertFalse(mismatch.message().contains(secret));

        byte[] nonEnvelope = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
        String nonEnvHeader = WebhookVerifier.generateHeader(secret, nonEnvelope, 1700000000L);
        WebhookVerifier.VerificationResult rawOk =
                WebhookVerifier.verify(secret, nonEnvHeader, nonEnvelope, 1700000000L, 300L);
        assertTrue(rawOk.valid());
        assertNull(rawOk.event());

        WebhookVerifier.VerificationResult envFail =
                WebhookVerifier.verifyAndParseEnvelope(List.of(secret), nonEnvHeader, nonEnvelope, 1700000000L, 300L);
        assertFalse(envFail.valid());
        assertEquals(WebhookVerifier.FailureReason.INVALID_ENVELOPE, envFail.reason());

        assertThrows(IllegalArgumentException.class, () -> WebhookVerifier.generateHeader("", raw, 1700000000L));
        assertThrows(IllegalArgumentException.class, () -> WebhookVerifier.generateHeader(secret, raw, -1L));
    }

    @Test
    void distinguishesTooManySecretsAndRejectsInvalidUtf8InEnvelopeParsing() {
        byte[] raw = SAMPLE_BODY.getBytes(StandardCharsets.UTF_8);
        String header = WebhookVerifier.generateHeader("whsec_0", raw, 1700000000L);
        List<String> tooMany = java.util.stream.IntStream.range(0, 17).mapToObj(i -> "whsec_" + i).toList();
        WebhookVerifier.VerificationResult res =
                WebhookVerifier.verify(tooMany, header, raw, 1700000000L, 300L);
        assertFalse(res.valid());
        assertEquals(WebhookVerifier.FailureReason.TOO_MANY_SECRETS, res.reason());

        byte[] invalidUtf8 = new byte[]{'{', '"', 'a', '"', ':', '"', (byte) 0xFF, (byte) 0xFE, '"', '}'};
        String badUtf8Header = WebhookVerifier.generateHeader("whsec_utf8", invalidUtf8, 1700000000L);
        WebhookVerifier.VerificationResult rawValid =
                WebhookVerifier.verify("whsec_utf8", badUtf8Header, invalidUtf8, 1700000000L, 300L);
        assertTrue(rawValid.valid());
        assertNull(rawValid.event(), "Malformed UTF-8 bytes must fail strict decoding instead of substituting U+FFFD");

        WebhookVerifier.VerificationResult strictEnv = WebhookVerifier.verifyAndParseEnvelope(
                List.of("whsec_utf8"), badUtf8Header, invalidUtf8, 1700000000L, 300L);
        assertFalse(strictEnv.valid());
        assertEquals(WebhookVerifier.FailureReason.INVALID_ENVELOPE, strictEnv.reason());
    }
}
