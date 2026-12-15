package io.paymos.eclipse.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * Pure JDK ({@link HttpClient}) Merchant API client for the Paymos Eclipse IDE plugin.
 *
 * <p>Targets the single shared host {@value PaymosConstants#DEFAULT_API_BASE_URL} (Live or Sandbox
 * selected solely by API key prefix), enforces TLS 1.2+ with HTTPS endpoint identification,
 * disables HTTP redirects ({@link HttpClient.Redirect#NEVER}), enforces a 2 MiB streaming response
 * body cap, parses RFC 9457 Problem Details, allowlists checkout {@code payment_url} links against
 * {@code https://paymos.io} and {@code https://*.paymos.io}, and redacts secrets from all errors.
 */
public final class PaymosClient {

    /** Default maximum response body size (2 MiB). */
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

    /** Default per-request HTTP timeout. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(20);

    /** Default retry count aligned with Paymos SDK conformance. */
    public static final int DEFAULT_MAX_RETRIES = 2;

    /** Default initial retry backoff delay aligned with Paymos SDK conformance. */
    public static final Duration DEFAULT_BASE_DELAY = Duration.ofMillis(150);

    private static final Set<String> SAFE_RETRY_METHODS = Set.of("GET", "HEAD", "OPTIONS");

    /** Pluggable HTTP transport interface for deterministic tests. */
    public interface Transport {
        RawResponse send(
                String method,
                URI uri,
                Map<String, String> headers,
                byte[] body,
                Duration timeout,
                int maxResponseBytes
        ) throws Exception;
    }

    /** Raw HTTP transport response. */
    public record RawResponse(int statusCode, String body, Map<String, List<String>> headers) {
        public RawResponse {
            Objects.requireNonNull(body, "body");
            headers = headers == null ? Map.of() : Map.copyOf(headers);
        }
    }

    /** Structured RFC 9457 Problem Details validation item. */
    public record ProblemError(String code, String field, String message) {
    }

    /** Structured RFC 9457 Problem Details parsed from non-2xx responses. */
    public record ProblemDetails(
            String type,
            String title,
            Integer status,
            String detail,
            String code,
            String field,
            List<ProblemError> errors
    ) {
    }

    /** Outcome of a Paymos Merchant API call. */
    public record ApiCallResult(
            int statusCode,
            String method,
            String requestPathAndQuery,
            long elapsedMillis,
            String rawBody,
            Object parsedJson,
            URI validatedCheckoutUrl,
            ProblemDetails problemDetails
    ) {
        public boolean isSuccess() {
            return statusCode >= 200 && statusCode < 300;
        }
    }

    /** Parsed {@code GET /v1/time} response with clock skew measurement. */
    public record ServerTimeResult(long serverTime, long localTime, long skewSeconds, ApiCallResult raw) {
    }

    /** Combined result of {@link #verifyConnectivity()}: server time/skew plus role-matched HMAC auth probe. */
    public record ConnectivityResult(ServerTimeResult serverTime, ApiCallResult authProbe) {
    }

    /** Non-retryable transport exception thrown when an HTTP response exceeds the configured byte limit. */
    public static final class ResponseTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        public ResponseTooLargeException(int maxBytes) {
            super("Paymos API response exceeded maximum size limit (" + maxBytes + " bytes).");
        }
    }

    /** Input parameters for {@code POST /v1/invoices}. */
    public record CreateInvoiceInput(
            String projectId,
            String amount,
            String currency,
            String externalOrderId
    ) {
    }

    /** Optional query filters for {@code GET /v1/invoices}. */
    public record InvoiceListFilter(
            Integer limit,
            String cursor,
            String projectId,
            List<String> statuses
    ) {
        public static InvoiceListFilter empty() {
            return new InvoiceListFilter(null, null, null, List.of());
        }
    }

    /** Exception raised on transport, redirect, size-bound, URL validation, or API failures (secret-redacted). */
    public static final class PaymosClientException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final int statusCode;
        private final transient ProblemDetails problemDetails;

        public PaymosClientException(String message, int statusCode, ProblemDetails problemDetails, Throwable cause) {
            super(message, cause);
            this.statusCode = statusCode;
            this.problemDetails = problemDetails;
        }

        public int statusCode() {
            return statusCode;
        }

        public ProblemDetails problemDetails() {
            return problemDetails;
        }
    }

    private final String apiKey;
    private final String apiSecret;
    private final SecretRedactor.KeyMetadata keyMetadata;
    private final String baseUrl;
    private final Transport transport;
    private final Clock clock;
    private final int maxRetries;
    private final Duration baseDelay;
    private final Duration timeout;
    private final int maxResponseBytes;

    /** Creates a production-hardened client targeting {@value PaymosConstants#DEFAULT_API_BASE_URL}. */
    public PaymosClient(String apiKey, String apiSecret) {
        this(
                apiKey,
                apiSecret,
                PaymosConstants.DEFAULT_API_BASE_URL,
                false,
                defaultTransport(),
                Clock.systemUTC(),
                DEFAULT_MAX_RETRIES,
                DEFAULT_BASE_DELAY,
                DEFAULT_TIMEOUT,
                DEFAULT_MAX_RESPONSE_BYTES
        );
    }

    /** Creates a client with an explicit HTTPS base URL (loopback HTTP disallowed). */
    public PaymosClient(String apiKey, String apiSecret, String baseUrl) {
        this(
                apiKey,
                apiSecret,
                baseUrl,
                false,
                defaultTransport(),
                Clock.systemUTC(),
                DEFAULT_MAX_RETRIES,
                DEFAULT_BASE_DELAY,
                DEFAULT_TIMEOUT,
                DEFAULT_MAX_RESPONSE_BYTES
        );
    }

    /** Creates a client with explicit transport, clock, retry, timeout, and response bounds. */
    public PaymosClient(
            String apiKey,
            String apiSecret,
            String baseUrl,
            boolean allowLoopbackHttp,
            Transport transport,
            Clock clock,
            int maxRetries,
            Duration baseDelay,
            Duration timeout,
            int maxResponseBytes
    ) {
        this.keyMetadata = SecretRedactor.classifyApiKey(apiKey);
        SecretRedactor.validateApiSecret(apiSecret);
        this.baseUrl = SecretRedactor.validateApiBaseUrl(baseUrl, allowLoopbackHttp);
        if (maxRetries < 0 || maxRetries > 5) {
            throw new IllegalArgumentException("maxRetries must be between 0 and 5.");
        }
        if (baseDelay == null || baseDelay.isNegative()) {
            throw new IllegalArgumentException("baseDelay must not be negative.");
        }
        if (timeout == null || timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive.");
        }
        if (maxResponseBytes < 1024 || maxResponseBytes > 16 * 1024 * 1024) {
            throw new IllegalArgumentException("maxResponseBytes must be between 1 KiB and 16 MiB.");
        }
        this.apiKey = apiKey;
        this.apiSecret = apiSecret;
        this.transport = Objects.requireNonNull(transport, "transport");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.maxRetries = maxRetries;
        this.baseDelay = baseDelay;
        this.timeout = timeout;
        this.maxResponseBytes = maxResponseBytes;
    }

    /** Returns validated key role, environment, and masked key display string. */
    public SecretRedactor.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    /** Returns the normalized API base URL. */
    public String baseUrl() {
        return baseUrl;
    }

    /** Calls {@code GET /v1/time} and computes local clock skew against {@code server_time}. */
    public ServerTimeResult getServerTime() {
        ApiCallResult res = execute("GET", "/v1/time", "", null);
        if (!(res.parsedJson() instanceof Map<?, ?>)) {
            throw new PaymosClientException("GET /v1/time did not return a JSON object.", res.statusCode(), null, null);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) res.parsedJson();
        Long serverTime = MiniJson.getLong(obj, "server_time");
        if (serverTime == null) {
            throw new PaymosClientException(
                    "GET /v1/time response is missing numeric field server_time.", res.statusCode(), null, null);
        }
        long local = clock.instant().getEpochSecond();
        return new ServerTimeResult(serverTime, local, serverTime - local, res);
    }

    /**
     * Verifies both host reachability/clock skew ({@code GET /v1/time}) and HMAC credential validity
     * using a role-matched authenticated probe ({@code GET /v1/invoices?limit=1} for {@code pk_*}
     * Payment keys, or {@code GET /v1/balances} for {@code rk_*} Payout keys).
     */
    public ConnectivityResult verifyConnectivity() {
        ServerTimeResult time = getServerTime();
        ApiCallResult authProbe = keyMetadata.role() == SecretRedactor.KeyRole.PAYMENT
                ? listInvoices(new InvoiceListFilter(1, null, null, List.of()))
                : getBalances();
        return new ConnectivityResult(time, authProbe);
    }

    /**
     * Calls {@code POST /v1/invoices} after validating currency and decimal precision,
     * and allowlists any returned checkout {@code payment_url}.
     */
    public ApiCallResult createInvoice(CreateInvoiceInput input) {
        Objects.requireNonNull(input, "input");
        if (input.projectId() == null || input.projectId().isBlank()) {
            throw new IllegalArgumentException("Project ID (prj_...) is required.");
        }
        if (input.currency() == null || input.currency().isBlank()) {
            throw new IllegalArgumentException("Invoice currency is required.");
        }
        if (input.externalOrderId() == null || input.externalOrderId().isBlank()) {
            throw new IllegalArgumentException("External Order ID is required.");
        }
        String normalizedCurrency = input.currency().trim().toUpperCase(Locale.ROOT);
        String validatedAmount = PaymosConstants.validateInvoiceAmount(input.amount(), normalizedCurrency);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("project_id", input.projectId().trim());
        payload.put("amount", validatedAmount);
        payload.put("currency", normalizedCurrency);
        payload.put("external_order_id", input.externalOrderId().trim());
        return execute("POST", "/v1/invoices", "", MiniJson.stringify(payload));
    }

    /** Calls {@code GET /v1/invoices} with deterministic RFC 3986 sorted query parameters. */
    public ApiCallResult listInvoices(InvoiceListFilter filter) {
        InvoiceListFilter effective = filter == null ? InvoiceListFilter.empty() : filter;
        Map<String, Object> queryParams = new LinkedHashMap<>();
        if (effective.limit() != null) {
            if (effective.limit() < 1 || effective.limit() > 100) {
                throw new IllegalArgumentException("limit must be between 1 and 100.");
            }
            queryParams.put("limit", effective.limit());
        }
        if (effective.cursor() != null && !effective.cursor().isBlank()) {
            queryParams.put("cursor", effective.cursor().trim());
        }
        if (effective.projectId() != null && !effective.projectId().isBlank()) {
            queryParams.put("project_id", effective.projectId().trim());
        }
        if (effective.statuses() != null && !effective.statuses().isEmpty()) {
            queryParams.put("status", effective.statuses());
        }
        String query = PaymosSigner.buildQuery(queryParams);
        return execute("GET", "/v1/invoices", query, null);
    }

    /** Calls {@code GET /v1/invoices/{id}} and validates any returned {@code payment_url}. */
    public ApiCallResult getInvoice(String invoiceId) {
        String encodedId = PaymosSigner.encodePathSegment(requireId(invoiceId, "Invoice ID"));
        return execute("GET", "/v1/invoices/" + encodedId, "", null);
    }

    /** Calls {@code POST /v1/invoices/{id}/cancel} with an audit reason (1-500 chars). */
    public ApiCallResult cancelInvoice(String invoiceId, String reason) {
        String encodedId = PaymosSigner.encodePathSegment(requireId(invoiceId, "Invoice ID"));
        if (reason == null || reason.isBlank()) {
            throw new IllegalArgumentException("Cancellation reason is required (1-500 characters).");
        }
        String trimmed = reason.trim();
        if (trimmed.length() > 500) {
            throw new IllegalArgumentException("Cancellation reason must not exceed 500 characters.");
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("reason", trimmed);
        return execute("POST", "/v1/invoices/" + encodedId + "/cancel", "", MiniJson.stringify(payload));
    }

    /** Calls {@code GET /v1/balances}. Requires a Payout key ({@code rk_live_*} or {@code rk_test_*}). */
    public ApiCallResult getBalances() {
        return execute("GET", "/v1/balances", "", null);
    }

    /** Executes a signed Paymos Merchant API request. */
    ApiCallResult execute(String method, String path, String query, String jsonBody) {
        String upperMethod = method.toUpperCase(Locale.ROOT);
        String safeQuery = query == null ? "" : query;
        byte[] bodyBytes = (jsonBody == null || jsonBody.isEmpty())
                ? new byte[0]
                : jsonBody.getBytes(StandardCharsets.UTF_8);

        long startNanos = System.nanoTime();
        for (int attempt = 0; attempt <= maxRetries; attempt++) {
            String timestamp = Long.toString(clock.instant().getEpochSecond());
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("Authorization", PaymosSigner.authorizationHeader(
                    apiKey, apiSecret, timestamp, upperMethod, path, safeQuery, bodyBytes));
            headers.put(PaymosConstants.REQUEST_TIMESTAMP_HEADER, timestamp);
            headers.put("Accept", "application/json");
            headers.put("User-Agent", PaymosConstants.USER_AGENT);
            if (bodyBytes.length > 0) {
                headers.put("Content-Type", "application/json");
            }

            RawResponse rawResponse;
            try {
                rawResponse = transport.send(
                        upperMethod,
                        URI.create(baseUrl + path + safeQuery),
                        headers,
                        bodyBytes,
                        timeout,
                        maxResponseBytes
                );
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new PaymosClientException("Paymos request was cancelled.", 0, null, interrupted);
            } catch (Exception failure) {
                if (attempt < maxRetries
                        && SAFE_RETRY_METHODS.contains(upperMethod)
                        && !isNonRetryableTransportFailure(failure)) {
                    sleepQuietly(backoffDelay(attempt));
                    continue;
                }
                String safeReason = SecretRedactor.redact(
                        failure.getClass().getSimpleName() + ": " + safeDescription(failure), apiSecret);
                throw new PaymosClientException("Paymos HTTP request failed (" + safeReason + ").", 0, null, null);
            }

            int status = rawResponse.statusCode();
            if (status >= 300 && status < 400) {
                throw new PaymosClientException(
                        "Paymos API returned redirect HTTP " + status + "; redirects are disabled for security.",
                        status,
                        null,
                        null
                );
            }
            if (attempt < maxRetries
                    && (status == 429 || (status >= 500 && SAFE_RETRY_METHODS.contains(upperMethod)))) {
                sleepQuietly(resolveRetryDelay(rawResponse.headers(), attempt));
                continue;
            }

            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
            String redactedBody = SecretRedactor.redact(rawResponse.body(), apiSecret);
            Object parsed = tryParseJson(redactedBody);

            if (status < 200 || status >= 300) {
                ProblemDetails problem = parseProblemDetails(status, parsed);
                String summary = SecretRedactor.redact(formatApiError(status, problem, redactedBody), apiSecret);
                throw new PaymosClientException(summary, status, problem, null);
            }

            URI checkoutUrl = extractAndValidateCheckoutUrl(status, parsed);
            return new ApiCallResult(
                    status,
                    upperMethod,
                    path + safeQuery,
                    elapsedMs,
                    redactedBody,
                    parsed,
                    checkoutUrl,
                    null
            );
        }
        throw new IllegalStateException("Unexpected retry termination.");
    }

    private static final class SharedHttpClientHolder {
        private static final AtomicInteger THREAD_COUNTER = new AtomicInteger(1);
        static final HttpClient INSTANCE = createClient();

        private static HttpClient createClient() {
            ClassLoader previousCl = Thread.currentThread().getContextClassLoader();
            ClassLoader systemCl = ClassLoader.getSystemClassLoader();
            ExecutorService daemonExecutor = Executors.newCachedThreadPool(runnable -> {
                Thread t = new Thread(runnable, "paymos-eclipse-http-" + THREAD_COUNTER.getAndIncrement());
                t.setDaemon(true);
                t.setContextClassLoader(systemCl);
                return t;
            });
            SSLParameters sslParams = new SSLParameters();
            sslParams.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
            sslParams.setEndpointIdentificationAlgorithm("HTTPS");
            try {
                // Prevent JDK HttpClient SelectorManager from pinning the OSGi bundle ClassLoader.
                Thread.currentThread().setContextClassLoader(systemCl);
                return HttpClient.newBuilder()
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .connectTimeout(Duration.ofSeconds(10))
                        .sslParameters(sslParams)
                        .executor(daemonExecutor)
                        .build();
            } finally {
                Thread.currentThread().setContextClassLoader(previousCl);
            }
        }
    }

    /** Default hardened JDK {@link HttpClient} transport (TLS 1.2+, no redirects, bounded response). */
    public static Transport defaultTransport() {
        return transportFor(SharedHttpClientHolder.INSTANCE);
    }

    static Transport transportFor(HttpClient client) {
        return (method, uri, headers, body, requestTimeout, maxBytes) -> {
            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(uri).timeout(requestTimeout);
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                reqBuilder.header(entry.getKey(), entry.getValue());
            }
            HttpRequest.BodyPublisher publisher = body.length == 0
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofByteArray(body);
            reqBuilder.method(method, publisher);

            CompletableFuture<HttpResponse<String>> future =
                    client.sendAsync(reqBuilder.build(), info -> new BoundedUtf8BodySubscriber(maxBytes));
            HttpResponse<String> httpResp;
            try {
                httpResp = future.get(requestTimeout.toNanos(), TimeUnit.NANOSECONDS);
            } catch (TimeoutException timeoutEx) {
                future.cancel(true);
                throw new HttpTimeoutException("Paymos API request timed out.");
            } catch (InterruptedException interrupted) {
                future.cancel(true);
                throw interrupted;
            } catch (ExecutionException execEx) {
                if (execEx.getCause() instanceof Exception cause) {
                    throw cause;
                }
                throw execEx;
            }

            return new RawResponse(httpResp.statusCode(), httpResp.body(), httpResp.headers().map());
        };
    }

    private static final class BoundedUtf8BodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private int totalBytes;

        BoundedUtf8BodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer buf : items) {
                int remaining = buf.remaining();
                if (remaining == 0) {
                    continue;
                }
                if (totalBytes > maxBytes - remaining) {
                    if (subscription != null) {
                        subscription.cancel();
                    }
                    result.completeExceptionally(new ResponseTooLargeException(maxBytes));
                    return;
                }
                byte[] bytes = new byte[remaining];
                buf.get(bytes);
                buffer.write(bytes, 0, remaining);
                totalBytes += remaining;
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            if (!result.isDone()) {
                result.complete(buffer.toString(StandardCharsets.UTF_8));
            }
        }
    }

    private static URI extractAndValidateCheckoutUrl(int status, Object parsed) {
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) parsed;
        String rawUrl = MiniJson.getString(obj, "payment_url");
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        try {
            return SecretRedactor.validateCheckoutUrl(rawUrl);
        } catch (IllegalArgumentException ex) {
            throw new PaymosClientException(
                    "Paymos API response contained an unsafe checkout payment_url.",
                    status,
                    null,
                    null
            );
        }
    }

    private static Object tryParseJson(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            return MiniJson.parse(body);
        } catch (MiniJson.JsonException ignored) {
            return null;
        }
    }

    private static ProblemDetails parseProblemDetails(int status, Object parsed) {
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) parsed;
        String type = MiniJson.getString(map, "type");
        String title = MiniJson.getString(map, "title");
        Long problemStatus = MiniJson.getLong(map, "status");
        String detail = MiniJson.getString(map, "detail");
        String code = MiniJson.getString(map, "code");
        String field = MiniJson.getString(map, "field");
        if (type == null && title == null && detail == null && code == null) {
            return null;
        }
        List<ProblemError> fieldErrors = new ArrayList<>();
        List<Object> rawErrors = MiniJson.getArray(map, "errors");
        if (rawErrors != null) {
            for (Object item : rawErrors) {
                if (item instanceof Map<?, ?>) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> errObj = (Map<String, Object>) item;
                    String eCode = MiniJson.getString(errObj, "code");
                    String eField = MiniJson.getString(errObj, "field");
                    String eMsg = MiniJson.getString(errObj, "message");
                    if (eCode != null && eMsg != null) {
                        fieldErrors.add(new ProblemError(eCode, eField, eMsg));
                    }
                }
            }
        }
        Integer resolvedStatus = problemStatus != null ? problemStatus.intValue() : status;
        return new ProblemDetails(type, title, resolvedStatus, detail, code, field, List.copyOf(fieldErrors));
    }

    private static boolean isNonRetryableTransportFailure(Throwable failure) {
        Throwable cursor = failure;
        for (int depth = 0; cursor != null && depth < 16; depth++) {
            if (cursor instanceof ResponseTooLargeException || cursor instanceof SSLException) {
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    private static String formatApiError(int status, ProblemDetails problem, String redactedBody) {
        if (problem != null) {
            StringBuilder sb = new StringBuilder("Paymos API HTTP ").append(status);
            if (problem.code() != null && !problem.code().isBlank()) {
                sb.append(" [").append(problem.code()).append("]");
            }
            if (problem.detail() != null && !problem.detail().isBlank()) {
                sb.append(": ").append(problem.detail());
            } else if (problem.title() != null && !problem.title().isBlank()) {
                sb.append(": ").append(problem.title());
            }
            if (problem.field() != null && !problem.field().isBlank()) {
                sb.append(" (field: ").append(problem.field()).append(")");
            }
            if (problem.errors() != null && !problem.errors().isEmpty()) {
                sb.append(" [");
                int limit = Math.min(problem.errors().size(), 10);
                for (int i = 0; i < limit; i++) {
                    if (i > 0) {
                        sb.append("; ");
                    }
                    ProblemError err = problem.errors().get(i);
                    if (err.field() != null && !err.field().isBlank()) {
                        sb.append(err.field()).append(": ");
                    }
                    sb.append(err.code()).append(" - ").append(err.message());
                }
                if (problem.errors().size() > limit) {
                    sb.append("; ...");
                }
                sb.append("]");
            }
            return sb.toString();
        }
        if (redactedBody != null && !redactedBody.isBlank()) {
            String snippet = redactedBody.length() > 240 ? redactedBody.substring(0, 240) + "..." : redactedBody;
            return "Paymos API HTTP " + status + ": " + snippet;
        }
        return "Paymos API HTTP " + status + " (empty response).";
    }

    private Duration resolveRetryDelay(Map<String, List<String>> headers, int attempt) {
        String retryAfter = null;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if ("Retry-After".equalsIgnoreCase(entry.getKey())
                    && entry.getValue() != null && !entry.getValue().isEmpty()) {
                retryAfter = entry.getValue().get(0);
                break;
            }
        }
        if (retryAfter != null && !retryAfter.isBlank()) {
            try {
                long secs = Long.parseLong(retryAfter.trim());
                if (secs >= 0) {
                    return Duration.ofSeconds(Math.min(secs, 30L));
                }
            } catch (NumberFormatException ignored) {
                try {
                    Duration delta = Duration.between(
                            clock.instant(),
                            ZonedDateTime.parse(retryAfter.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant());
                    if (!delta.isNegative()) {
                        return delta.compareTo(Duration.ofSeconds(30)) > 0 ? Duration.ofSeconds(30) : delta;
                    }
                    return Duration.ZERO;
                } catch (DateTimeParseException ignoredDate) {
                    // Fall through to exponential backoff.
                }
            }
        }
        return backoffDelay(attempt);
    }

    private Duration backoffDelay(int attempt) {
        return baseDelay.multipliedBy(1L << attempt);
    }

    private static void sleepQuietly(Duration delay) {
        if (delay == null || delay.isZero() || delay.isNegative()) {
            return;
        }
        try {
            Thread.sleep(delay.toMillis());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new PaymosClientException("Paymos retry wait interrupted.", 0, null, interrupted);
        }
    }

    private static String requireId(String value, String label) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(label + " is required.");
        }
        return value.trim();
    }

    private static String safeDescription(Throwable failure) {
        String detail = failure.getLocalizedMessage();
        return detail == null || detail.isBlank() ? "transport failure" : detail;
    }
}
