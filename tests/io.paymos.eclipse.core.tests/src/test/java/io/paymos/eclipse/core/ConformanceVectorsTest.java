package io.paymos.eclipse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Self-contained Paymos SDK conformance test suite pinning and verifying all 20/20 canonical
 * vectors from {@code contract.json} (3 request-signing vectors + 1 dual-v1 webhook vector +
 * 16 TON raw/friendly/v1/v2 webhook vectors).
 */
class ConformanceVectorsTest {

    private static final Map<String, Object> CONTRACT = loadContract();

    record FieldExpectation(String[] path, Object expectedValue) {
    }

    record TonWebhookVector(
            String name,
            String eventId,
            String eventType,
            int version,
            String header,
            String rawBody,
            List<FieldExpectation> expectations
    ) {
        @Override
        public String toString() {
            return name;
        }
    }

    @Test
    void contractBaseUrlAndSchemaMatchCanon() {
        assertEquals(1L, MiniJson.getLong(CONTRACT, "schema"));
        assertEquals(PaymosConstants.DEFAULT_API_BASE_URL, MiniJson.getString(CONTRACT, "base_url"));
        Map<String, Object> signing = MiniJson.getObject(CONTRACT, "request_signing");
        assertNotNull(signing);
        assertEquals(PaymosConstants.REQUEST_TIMESTAMP_HEADER, MiniJson.getString(signing, "timestamp_header"));
    }

    @Test
    void vector01_postSigning() {
        Map<String, Object> vec = vectorObject("post_signing");
        String apiKey = MiniJson.getString(vec, "api_key");
        String apiSecret = MiniJson.getString(vec, "api_secret");
        String timestamp = MiniJson.getString(vec, "timestamp");
        String method = MiniJson.getString(vec, "method");
        String path = MiniJson.getString(vec, "path");
        String query = MiniJson.getString(vec, "query");
        String body = MiniJson.getString(vec, "body");

        assertEquals(
                "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
                PaymosSigner.bodyHash(body.getBytes(StandardCharsets.UTF_8))
        );
        assertEquals(MiniJson.getString(vec, "body_sha256"),
                PaymosSigner.bodyHash(body.getBytes(StandardCharsets.UTF_8)));

        String canonical = PaymosSigner.stringToSign(timestamp, method, path, query, body);
        String sig = PaymosSigner.sign(apiSecret, canonical);
        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", sig);
        assertEquals(MiniJson.getString(vec, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(apiKey, apiSecret, timestamp, method, path, query, body);
        assertEquals("HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", auth);
        assertEquals(MiniJson.getString(vec, "authorization"), auth);
    }

    @Test
    void vector02_postEmptyBodySigning() {
        Map<String, Object> vec = vectorObject("post_empty_body_signing");
        assertEquals("", PaymosSigner.bodyHash(new byte[0]));
        assertEquals("", PaymosSigner.bodyHash(null));
        assertEquals("", MiniJson.getString(vec, "body_sha256"));

        String canonical = PaymosSigner.stringToSign(
                MiniJson.getString(vec, "timestamp"),
                MiniJson.getString(vec, "method"),
                MiniJson.getString(vec, "path"),
                MiniJson.getString(vec, "query"),
                MiniJson.getString(vec, "body")
        );
        assertTrue(canonical.endsWith("\n"), "Bodyless canonical string must end with trailing newline");

        String sig = PaymosSigner.sign(MiniJson.getString(vec, "api_secret"), canonical);
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", sig);
        assertEquals(MiniJson.getString(vec, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(
                MiniJson.getString(vec, "api_key"),
                MiniJson.getString(vec, "api_secret"),
                MiniJson.getString(vec, "timestamp"),
                MiniJson.getString(vec, "method"),
                MiniJson.getString(vec, "path"),
                MiniJson.getString(vec, "query"),
                MiniJson.getString(vec, "body")
        );
        assertEquals("HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", auth);
        assertEquals(MiniJson.getString(vec, "authorization"), auth);
    }

    @Test
    void vector03_getQuerySigning() {
        Map<String, Object> vec = vectorObject("get_query_signing");
        Map<String, Object> filters = new LinkedHashMap<>();
        filters.put("status", List.of("paid_over", "paid"));
        filters.put("project_id", "prj/a");
        filters.put("limit", 50);

        String query = PaymosSigner.buildQuery(filters);
        assertEquals("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", query);
        assertEquals(MiniJson.getString(vec, "query"), query);

        String canonical = PaymosSigner.stringToSign(
                MiniJson.getString(vec, "timestamp"),
                MiniJson.getString(vec, "method"),
                MiniJson.getString(vec, "path"),
                query,
                MiniJson.getString(vec, "body")
        );
        String sig = PaymosSigner.sign(MiniJson.getString(vec, "api_secret"), canonical);
        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", sig);
        assertEquals(MiniJson.getString(vec, "signature"), sig);
    }

    @Test
    void vector04_webhookDualV1Signature() {
        Map<String, Object> vec = vectorObject("webhook");
        String secret = MiniJson.getString(vec, "secret");
        long now = MiniJson.getLong(vec, "now");
        long tolerance = MiniJson.getLong(vec, "tolerance_seconds");
        String rawBody = MiniJson.getString(vec, "raw_body");
        String expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        assertEquals(expectedSig, MiniJson.getString(vec, "signature"));

        assertEquals(
                "t=1700000000,v1=" + expectedSig,
                WebhookVerifier.generateHeader(secret, rawBody.getBytes(StandardCharsets.UTF_8), 1700000000L)
        );

        WebhookVerifier.VerificationResult result = WebhookVerifier.verifyAndParseEnvelope(
                List.of(secret),
                MiniJson.getString(vec, "header"),
                rawBody.getBytes(StandardCharsets.UTF_8),
                now,
                tolerance
        );

        assertTrue(result.valid(), () -> "Expected valid webhook: " + result.message());
        assertEquals(1700000000L, result.timestamp());
        assertEquals(0, result.matchedSecretIndex());
        assertEquals(1, result.matchedSignatureIndex());
        assertNotNull(result.event());
        assertEquals("evt_123", result.event().eventId());
        assertEquals("invoice.paid", result.event().eventType());
        assertEquals(1, result.event().version());
        assertEquals(1700000000L, result.event().occurredAt());
        assertEquals("inv_123", MiniJson.getPath(result.event().data(), "invoice_id"));
    }

    @Test
    void tonWebhookVectorCountIsExactlySixteen() {
        assertEquals(16, tonWebhookVectors().size(),
                "Total canonical vectors must be 4 core + 16 TON webhook vectors = 20/20");
    }

    @ParameterizedTest(name = "TON vector [{index}/16]: {0}")
    @MethodSource("tonWebhookVectors")
    void vectors05to20_tonWebhooks(TonWebhookVector vector) {
        Map<String, Object> tonBlock = vectorObject("ton_webhooks");
        String secret = MiniJson.getString(tonBlock, "secret");
        long now = MiniJson.getLong(tonBlock, "now");

        WebhookVerifier.VerificationResult result = WebhookVerifier.verifyAndParseEnvelope(
                List.of(secret),
                vector.header(),
                vector.rawBody().getBytes(StandardCharsets.UTF_8),
                now,
                300L
        );

        assertTrue(result.valid(), () -> vector.name() + " failed: " + result.message());
        assertNotNull(result.event());
        assertEquals(vector.eventId(), result.event().eventId());
        assertEquals(vector.eventType(), result.event().eventType());
        assertEquals(vector.version(), result.event().version());
        assertEquals(now, result.event().occurredAt());

        for (FieldExpectation exp : vector.expectations()) {
            Object actual = MiniJson.getPath(result.event().data(), exp.path());
            assertEquals(
                    exp.expectedValue(),
                    actual,
                    () -> vector.name() + " field " + String.join(".", exp.path())
            );
        }
    }

    @SuppressWarnings("unchecked")
    static List<TonWebhookVector> tonWebhookVectors() {
        Map<String, Object> tonBlock = vectorObject("ton_webhooks");
        List<Object> rawList = MiniJson.getArray(tonBlock, "vectors");
        assertNotNull(rawList);
        List<TonWebhookVector> result = new ArrayList<>();
        for (Object item : rawList) {
            Map<String, Object> map = (Map<String, Object>) item;
            List<FieldExpectation> exps = new ArrayList<>();
            List<Object> rawExps = MiniJson.getArray(map, "expect");
            if (rawExps != null) {
                for (Object rawExp : rawExps) {
                    Map<String, Object> expMap = (Map<String, Object>) rawExp;
                    List<Object> pathObj = MiniJson.getArray(expMap, "path");
                    String[] path = new String[pathObj.size()];
                    for (int i = 0; i < pathObj.size(); i++) {
                        path[i] = (String) pathObj.get(i);
                    }
                    exps.add(new FieldExpectation(path, expMap.get("value")));
                }
            }
            result.add(new TonWebhookVector(
                    MiniJson.getString(map, "name"),
                    MiniJson.getString(map, "event_id"),
                    MiniJson.getString(map, "event_type"),
                    MiniJson.getLong(map, "version").intValue(),
                    MiniJson.getString(map, "header"),
                    MiniJson.getString(map, "raw_body"),
                    List.copyOf(exps)
            ));
        }
        return result;
    }

    private static Map<String, Object> vectorObject(String name) {
        Map<String, Object> vectors = MiniJson.getObject(CONTRACT, "vectors");
        assertNotNull(vectors, "contract.json missing vectors block");
        Map<String, Object> entry = MiniJson.getObject(vectors, name);
        assertNotNull(entry, "contract.json missing vector " + name);
        return entry;
    }

    private static Map<String, Object> loadContract() {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/contract.json")) {
            assertNotNull(in, "contract.json fixture must exist on test classpath");
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            return MiniJson.parseObject(json);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to load contract.json fixture", ex);
        }
    }
}
