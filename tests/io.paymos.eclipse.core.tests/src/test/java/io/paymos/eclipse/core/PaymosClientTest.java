package io.paymos.eclipse.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * End-to-end loopback {@link HttpServer} tests for {@link PaymosClient} covering all supported
 * endpoints, HMAC signing verification, redirect refusal, 2 MiB size bounds, RFC 9457 ProblemDetails
 * parsing, checkout URL allowlist, secret redaction, currency decimal validation, and retries.
 */
class PaymosClientTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC);

    private HttpServer server;
    private String baseUrl;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void getServerTimeSignsBodylessRequestAndMeasuresSkew() {
        AtomicReference<String> capturedAuth = new AtomicReference<>();
        AtomicReference<String> capturedTs = new AtomicReference<>();
        AtomicReference<String> capturedUa = new AtomicReference<>();
        AtomicReference<String> capturedContentType = new AtomicReference<>();

        server.createContext("/v1/time", exchange -> {
            capturedAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            capturedTs.set(exchange.getRequestHeaders().getFirst(PaymosConstants.REQUEST_TIMESTAMP_HEADER));
            capturedUa.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            capturedContentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
            writeJson(exchange, 200, "{\"server_time\":1700000005}");
        });

        PaymosClient client = loopbackClient("pk_test_eclipse_1", "sk_test_secret_1", 2, 1024 * 1024);
        PaymosClient.ServerTimeResult result = client.getServerTime();

        assertEquals(1700000005L, result.serverTime());
        assertEquals(1700000000L, result.localTime());
        assertEquals(5L, result.skewSeconds());
        assertEquals("1700000000", capturedTs.get());
        assertEquals(PaymosConstants.USER_AGENT, capturedUa.get());
        assertEquals(null, capturedContentType.get());

        String expectedAuth = PaymosSigner.authorizationHeader(
                "pk_test_eclipse_1", "sk_test_secret_1", "1700000000", "GET", "/v1/time", "", "");
        assertEquals(expectedAuth, capturedAuth.get());
    }

    @Test
    void createInvoiceValidatesDecimalsSignsBodyAndAllowlistsCheckoutUrl() {
        AtomicReference<String> capturedBody = new AtomicReference<>();
        AtomicReference<String> capturedAuth = new AtomicReference<>();

        server.createContext("/v1/invoices", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            capturedBody.set(body);
            capturedAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            writeJson(exchange, 201,
                    "{\"invoice_id\":\"inv_ecl_1\",\"status\":\"awaiting_client\",\"is_test\":true,"
                            + "\"payment_url\":\"https://checkout.paymos.io/invoice/inv_ecl_1\"}");
        });

        PaymosClient client = loopbackClient("pk_test_eclipse_1", "sk_test_secret_1", 0, 1024 * 1024);
        PaymosClient.ApiCallResult res = client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "0.015000", "xaut", "ord-xaut-1"));

        assertTrue(res.isSuccess());
        assertEquals(201, res.statusCode());
        assertEquals("https://checkout.paymos.io/invoice/inv_ecl_1", res.validatedCheckoutUrl().toString());
        assertEquals(
                "{\"project_id\":\"prj_1\",\"amount\":\"0.015000\",\"currency\":\"XAUT\",\"external_order_id\":\"ord-xaut-1\"}",
                capturedBody.get()
        );
        String expectedAuth = PaymosSigner.authorizationHeader(
                "pk_test_eclipse_1", "sk_test_secret_1", "1700000000", "POST", "/v1/invoices", "", capturedBody.get());
        assertEquals(expectedAuth, capturedAuth.get());
    }

    @Test
    void listGetCancelInvoicesAndGetBalancesWorkOverLoopback() {
        AtomicReference<String> capturedListQuery = new AtomicReference<>();
        AtomicReference<String> capturedCancelBody = new AtomicReference<>();

        server.createContext("/v1/invoices", exchange -> {
            String path = exchange.getRequestURI().getRawPath();
            if ("GET".equals(exchange.getRequestMethod()) && "/v1/invoices".equals(path)) {
                capturedListQuery.set(exchange.getRequestURI().getRawQuery());
                writeJson(exchange, 200, "{\"items\":[{\"invoice_id\":\"inv_1\"}],\"next_cursor\":null}");
            } else if ("GET".equals(exchange.getRequestMethod()) && "/v1/invoices/inv_1".equals(path)) {
                writeJson(exchange, 200,
                        "{\"invoice_id\":\"inv_1\",\"payment_url\":\"https://pay.paymos.io/i/inv_1\"}");
            } else if ("POST".equals(exchange.getRequestMethod()) && "/v1/invoices/inv_1/cancel".equals(path)) {
                capturedCancelBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                writeJson(exchange, 200, "{\"invoice_id\":\"inv_1\",\"status\":\"cancelled\"}");
            } else {
                writeJson(exchange, 404, "{\"title\":\"Not Found\",\"status\":404}");
            }
        });
        server.createContext("/v1/balances", exchange ->
                writeJson(exchange, 200, "[{\"currency\":\"USDT\",\"available\":\"125.50\"}]"));

        PaymosClient payClient = loopbackClient("pk_test_eclipse_1", "sk_test_secret_1", 0, 1024 * 1024);
        PaymosClient.ApiCallResult listRes = payClient.listInvoices(
                new PaymosClient.InvoiceListFilter(50, null, "prj/a", List.of("paid_over", "paid")));
        assertEquals(200, listRes.statusCode());
        assertEquals("limit=50&project_id=prj%2Fa&status=paid&status=paid_over", capturedListQuery.get());

        PaymosClient.ApiCallResult getRes = payClient.getInvoice("inv_1");
        assertEquals("https://pay.paymos.io/i/inv_1", getRes.validatedCheckoutUrl().toString());

        PaymosClient.ApiCallResult cancelRes = payClient.cancelInvoice("inv_1", "Customer requested cancel");
        assertEquals(200, cancelRes.statusCode());
        assertEquals("{\"reason\":\"Customer requested cancel\"}", capturedCancelBody.get());

        PaymosClient payoutClient = loopbackClient("rk_test_eclipse_1", "sk_test_secret_1", 0, 1024 * 1024);
        assertEquals(SecretRedactor.KeyRole.PAYOUT, payoutClient.keyMetadata().role());
        assertEquals(SecretRedactor.KeyEnvironment.SANDBOX, payoutClient.keyMetadata().environment());
        PaymosClient.ApiCallResult balancesRes = payoutClient.getBalances();
        assertEquals(200, balancesRes.statusCode());
        assertInstanceOf(List.class, balancesRes.parsedJson());
    }

    @Test
    void verifyConnectivityRunsRoleMatchedAuthenticatedProbeAndFailsOn401() {
        AtomicInteger paymentProbeHits = new AtomicInteger();
        AtomicInteger payoutProbeHits = new AtomicInteger();

        server.createContext("/v1/time", exchange -> writeJson(exchange, 200, "{\"server_time\":1700000002}"));
        server.createContext("/v1/invoices", exchange -> {
            paymentProbeHits.incrementAndGet();
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            if (auth != null && auth.startsWith("HMAC-SHA256 pk_test_bad:")) {
                writeJson(exchange, 401,
                        "{\"type\":\"about:blank\",\"title\":\"Unauthorized\",\"status\":401,"
                                + "\"detail\":\"Invalid signature.\",\"code\":\"unauthorized\"}");
            } else {
                assertEquals("limit=1", exchange.getRequestURI().getRawQuery());
                writeJson(exchange, 200, "{\"items\":[],\"next_cursor\":null}");
            }
        });
        server.createContext("/v1/balances", exchange -> {
            payoutProbeHits.incrementAndGet();
            writeJson(exchange, 200, "[{\"currency\":\"USDT\",\"available\":\"50.00\"}]");
        });

        PaymosClient goodPayment = loopbackClient("pk_test_good", "sk_test_secret_1", 0, 1024 * 1024);
        PaymosClient.ConnectivityResult payConn = goodPayment.verifyConnectivity();
        assertEquals(1700000002L, payConn.serverTime().serverTime());
        assertEquals(2L, payConn.serverTime().skewSeconds());
        assertEquals(200, payConn.authProbe().statusCode());
        assertEquals("/v1/invoices?limit=1", payConn.authProbe().requestPathAndQuery());
        assertEquals(1, paymentProbeHits.get());

        PaymosClient goodPayout = loopbackClient("rk_test_good", "sk_test_secret_1", 0, 1024 * 1024);
        PaymosClient.ConnectivityResult payoutConn = goodPayout.verifyConnectivity();
        assertEquals(200, payoutConn.authProbe().statusCode());
        assertEquals("/v1/balances", payoutConn.authProbe().requestPathAndQuery());
        assertEquals(1, payoutProbeHits.get());

        PaymosClient badPayment = loopbackClient("pk_test_bad", "sk_test_wrong_secret", 0, 1024 * 1024);
        PaymosClient.PaymosClientException authEx = assertThrows(
                PaymosClient.PaymosClientException.class, badPayment::verifyConnectivity);
        assertEquals(401, authEx.statusCode());
        assertNotNull(authEx.problemDetails());
        assertEquals("unauthorized", authEx.problemDetails().code());
    }

    @Test
    void rejectsHttpRedirectsWithoutFollowing() {
        AtomicInteger redirectTargetHits = new AtomicInteger();
        server.createContext("/v1/time", exchange -> {
            exchange.getResponseHeaders().add("Location", baseUrl + "/stolen");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.createContext("/stolen", exchange -> {
            redirectTargetHits.incrementAndGet();
            writeJson(exchange, 200, "{\"server_time\":1700000000}");
        });

        PaymosClient client = loopbackClient("pk_test_eclipse_1", "sk_test_secret_1", 0, 1024 * 1024);
        PaymosClient.PaymosClientException ex = assertThrows(
                PaymosClient.PaymosClientException.class, client::getServerTime);
        assertEquals(302, ex.statusCode());
        assertEquals(0, redirectTargetHits.get(), "Redirects must NEVER be followed");
    }

    @Test
    void rejectsOversizedResponseBodyWithoutRetrying() {
        AtomicInteger hits = new AtomicInteger();
        server.createContext("/v1/time", exchange -> {
            hits.incrementAndGet();
            byte[] huge = new byte[4096];
            Arrays.fill(huge, (byte) 'a');
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, huge.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(huge);
            }
        });

        PaymosClient client = loopbackClient("pk_test_eclipse_1", "sk_test_secret_1", 2, 1024);
        PaymosClient.PaymosClientException ex = assertThrows(
                PaymosClient.PaymosClientException.class, client::getServerTime);
        assertTrue(ex.getMessage().contains("exceeded maximum size limit"));
        assertEquals(1, hits.get(), "Oversized responses must never be retried");
    }

    @Test
    void doesNotRetrySslExceptions() {
        AtomicInteger attempts = new AtomicInteger();
        PaymosClient.Transport failingTls = (method, uri, headers, body, timeout, maxBytes) -> {
            attempts.incrementAndGet();
            throw new SSLHandshakeException("certificate validation failed");
        };
        PaymosClient client = new PaymosClient(
                "pk_test_eclipse_1",
                "sk_test_secret_1",
                PaymosConstants.DEFAULT_API_BASE_URL,
                false,
                failingTls,
                FIXED_CLOCK,
                2,
                Duration.ofMillis(1),
                Duration.ofSeconds(5),
                1024 * 1024
        );
        assertThrows(PaymosClient.PaymosClientException.class, client::getServerTime);
        assertEquals(1, attempts.get(), "SSLException must never be retried");
    }

    @Test
    void parsesRfc9457ProblemDetailsFlatAndMultiAndRedactsSecrets() {
        String secret = "sk_test_super_sensitive_value_999";
        server.createContext("/v1/invoices/flat", exchange -> writeJson(exchange, 409,
                "{\"type\":\"about:blank\",\"title\":\"Conflict\",\"status\":409,"
                        + "\"detail\":\"Duplicate client_request_id\",\"code\":\"conflict\","
                        + "\"field\":\"client_request_id\"}"));
        server.createContext("/v1/invoices/multi", exchange -> writeJson(exchange, 400,
                "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,"
                        + "\"detail\":\"Validation failed for " + secret + "\",\"code\":\"validation_failed\","
                        + "\"errors\":[{\"code\":\"field_required\",\"field\":\"address\",\"message\":\"Required.\"}]}"));

        PaymosClient client = loopbackClient("pk_test_eclipse_1", secret, 0, 1024 * 1024);

        PaymosClient.PaymosClientException flatEx = assertThrows(
                PaymosClient.PaymosClientException.class, () -> client.getInvoice("flat"));
        assertEquals(409, flatEx.statusCode());
        assertNotNull(flatEx.problemDetails());
        assertEquals("conflict", flatEx.problemDetails().code());
        assertEquals("client_request_id", flatEx.problemDetails().field());
        assertTrue(flatEx.getMessage().contains("client_request_id"));

        PaymosClient.PaymosClientException multiEx = assertThrows(
                PaymosClient.PaymosClientException.class, () -> client.getInvoice("multi"));
        assertEquals(400, multiEx.statusCode());
        assertNotNull(multiEx.problemDetails());
        assertEquals("validation_failed", multiEx.problemDetails().code());
        assertEquals(1, multiEx.problemDetails().errors().size());
        assertEquals("field_required", multiEx.problemDetails().errors().get(0).code());
        assertEquals("address", multiEx.problemDetails().errors().get(0).field());
        assertTrue(multiEx.getMessage().contains("address"));
        assertTrue(multiEx.getMessage().contains("field_required"));
        assertFalse(multiEx.getMessage().contains(secret), "API secret must be redacted from exception messages");
        assertTrue(multiEx.getMessage().contains("[REDACTED]"));
    }

    @Test
    void rejectsUnsafeCheckoutUrlsFromApiResponses() {
        List<String> unsafeUrls = List.of(
                "http://checkout.paymos.io/invoice/inv_1",
                "https://evil.example/invoice/inv_1",
                "https://notpaymos.io/invoice/inv_1",
                "https://paymos.io.evil.com/invoice/inv_1",
                "https://checkout.paymos.io\\@evil.example/invoice/inv_1",
                "https://@checkout.paymos.io/invoice/inv_1",
                "https://user:pass@checkout.paymos.io/invoice/inv_1",
                "https://checkout.paymos.io:/invoice/inv_1",
                "https://checkout.paymos.io:8443/invoice/inv_1",
                "https://checkout.paymos.io/invoice/../admin",
                "https://checkout.paymos.io/invoice/%252e%252e/admin",
                "https://checkout.paymos.io/invoice/inv_\u202E1",
                "https://checkout.paymos.io/invoice/inv_\u200B1",
                "https://checkout.paymos.io/invoice/inv_\u00A01",
                "https://checkout.paymos.io/"
        );

        AtomicInteger idx = new AtomicInteger();
        server.createContext("/v1/invoices/unsafe", exchange -> {
            String bad = unsafeUrls.get(idx.getAndIncrement());
            writeJson(exchange, 200, MiniJson.stringify(Map.of("invoice_id", "inv_1", "payment_url", bad)));
        });

        PaymosClient client = loopbackClient("pk_test_eclipse_1", "sk_test_secret_1", 0, 1024 * 1024);
        for (int i = 0; i < unsafeUrls.size(); i++) {
            assertThrows(PaymosClient.PaymosClientException.class, () -> client.getInvoice("unsafe"));
        }
    }

    @Test
    void retriesSafeGetOn503AndPostOn429ButNeverRetriesPostOn500() {
        AtomicInteger getAttempts = new AtomicInteger();
        AtomicInteger post429Attempts = new AtomicInteger();
        AtomicInteger post500Attempts = new AtomicInteger();

        server.createContext("/v1/time", exchange -> {
            if (getAttempts.incrementAndGet() == 1) {
                writeJson(exchange, 503, "{\"title\":\"Unavailable\",\"status\":503}");
            } else {
                writeJson(exchange, 200, "{\"server_time\":1700000000}");
            }
        });
        server.createContext("/v1/invoices", exchange -> {
            if (post429Attempts.incrementAndGet() == 1) {
                exchange.getResponseHeaders().add("Retry-After", "0");
                writeJson(exchange, 429, "{\"title\":\"Rate Limited\",\"status\":429}");
            } else {
                writeJson(exchange, 201, "{\"invoice_id\":\"inv_retry_ok\"}");
            }
        });
        server.createContext("/v1/invoices/inv_fail/cancel", exchange -> {
            post500Attempts.incrementAndGet();
            writeJson(exchange, 500, "{\"title\":\"Server Error\",\"status\":500}");
        });

        PaymosClient client = loopbackClient("pk_test_eclipse_1", "sk_test_secret_1", 2, 1024 * 1024);
        assertEquals(1700000000L, client.getServerTime().serverTime());
        assertEquals(2, getAttempts.get());

        assertEquals(201, client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "10.00", "USD", "ord-429")).statusCode());
        assertEquals(2, post429Attempts.get());

        assertThrows(PaymosClient.PaymosClientException.class, () -> client.cancelInvoice("inv_fail", "test"));
        assertEquals(1, post500Attempts.get(), "POST must never retry on HTTP 500");
    }

    @Test
    void enforcesHttpsAndValidKeyPrefixesAndInvoicePrecision() {
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosClient("pk_test_1", "sk_test_1", "http://api.paymos.io"));
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosClient("wgt_public_key", "sk_test_1"));
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosClient("invalid_key_1", "sk_test_1"));

        PaymosClient client = loopbackClient("pk_test_1", "sk_test_1", 0, 1024 * 1024);
        assertThrows(IllegalArgumentException.class, () -> client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "100.5", "JPY", "ord-jpy")));
        assertThrows(IllegalArgumentException.class, () -> client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "10.123", "USD", "ord-usd")));
        assertThrows(IllegalArgumentException.class, () -> client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "10.1234", "KWD", "ord-kwd")));
        assertThrows(IllegalArgumentException.class, () -> client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "0.1234567", "XAUT", "ord-xaut")));
        assertThrows(IllegalArgumentException.class, () -> client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "10.00", "BTC", "ord-btc")));
        assertThrows(IllegalArgumentException.class, () -> client.createInvoice(
                new PaymosClient.CreateInvoiceInput("prj_1", "0.00", "USD", "ord-zero")));
    }

    private PaymosClient loopbackClient(String apiKey, String apiSecret, int maxRetries, int maxBytes) {
        return new PaymosClient(
                apiKey,
                apiSecret,
                baseUrl,
                true,
                PaymosClient.defaultTransport(),
                FIXED_CLOCK,
                maxRetries,
                Duration.ofMillis(10),
                Duration.ofSeconds(5),
                maxBytes
        );
    }

    private static void writeJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
