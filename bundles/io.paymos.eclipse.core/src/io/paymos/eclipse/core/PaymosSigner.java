package io.paymos.eclipse.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Canonical Paymos Merchant API HMAC-SHA256 request signer and RFC 3986 query/path encoder.
 *
 * <p>Implements the exact Paymos wire contract:
 * <ul>
 *   <li>Canonical string: {@code {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}}</li>
 *   <li>{@code body_hash}: lowercase hex SHA-256 of exact UTF-8 body bytes, or {@code ""} when empty</li>
 *   <li>{@code Authorization}: {@code HMAC-SHA256 {api_key}:{base64_hmac_sha256}}</li>
 *   <li>{@code X-Request-Timestamp}: Unix timestamp in seconds</li>
 * </ul>
 */
public final class PaymosSigner {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();

    private PaymosSigner() {
    }

    /**
     * Computes the canonical Paymos body hash: lowercase hex SHA-256 of exact UTF-8 bytes,
     * or the empty string {@code ""} when there is no body.
     */
    public static String bodyHash(byte[] body) {
        if (body == null || body.length == 0) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
            return LOWER_HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    /** Builds the canonical string signed by Paymos Merchant API requests. */
    public static String stringToSign(String timestamp, String method, String path, String query, byte[] body) {
        if (!isCanonicalUnixTimestamp(timestamp)) {
            throw new IllegalArgumentException("Timestamp must be a canonical non-negative Unix timestamp in ASCII digits.");
        }
        if (method == null || method.isBlank() || containsControlOrWhitespace(method)) {
            throw new IllegalArgumentException("HTTP method must be non-empty without control characters or whitespace.");
        }
        if (path == null || !path.startsWith("/") || containsControlOrWhitespace(path)
                || path.indexOf('?') >= 0 || path.indexOf('#') >= 0) {
            throw new IllegalArgumentException("Path must start with '/' and must not contain '?', '#', control characters, or whitespace.");
        }
        String safeQuery = query == null ? "" : query;
        if (!safeQuery.isEmpty()) {
            if (!safeQuery.startsWith("?") || safeQuery.indexOf('#') >= 0 || containsControlOrWhitespace(safeQuery)) {
                throw new IllegalArgumentException("Non-empty query must start with '?' and must not contain '#', control characters, or whitespace.");
            }
        }
        return timestamp
                + "\n"
                + method.toUpperCase(Locale.ROOT)
                + "\n"
                + path
                + "\n"
                + safeQuery
                + "\n"
                + bodyHash(body);
    }

    /** Builds the canonical string signed by Paymos Merchant API requests from a UTF-8 body string. */
    public static String stringToSign(String timestamp, String method, String path, String query, String body) {
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return stringToSign(timestamp, method, path, query, bytes);
    }

    /** Computes a Base64-encoded HMAC-SHA256 signature over the canonical string. */
    public static String sign(String apiSecret, String canonicalString) {
        SecretRedactor.validateApiSecret(apiSecret);
        if (canonicalString == null) {
            throw new IllegalArgumentException("Canonical string is required.");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(apiSecret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            byte[] signature = mac.doFinal(canonicalString.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(signature);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    /** Builds the complete {@code Authorization} header value ({@code HMAC-SHA256 {api_key}:{base64}}). */
    public static String authorizationHeader(
            String apiKey,
            String apiSecret,
            String timestamp,
            String method,
            String path,
            String query,
            byte[] body
    ) {
        SecretRedactor.classifyApiKey(apiKey);
        if (apiKey.indexOf(':') >= 0) {
            throw new IllegalArgumentException("API key must not contain ':'.");
        }
        String signature = sign(apiSecret, stringToSign(timestamp, method, path, query, body));
        return PaymosConstants.AUTH_SCHEME_PREFIX + apiKey + ":" + signature;
    }

    /** Builds the complete {@code Authorization} header value from a UTF-8 body string. */
    public static String authorizationHeader(
            String apiKey,
            String apiSecret,
            String timestamp,
            String method,
            String path,
            String query,
            String body
    ) {
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return authorizationHeader(apiKey, apiSecret, timestamp, method, path, query, bytes);
    }

    /** RFC 3986 percent-encodes a single URL path segment. */
    public static String encodePathSegment(String segment) {
        if (segment == null || segment.isBlank()) {
            throw new IllegalArgumentException("Path segment is required.");
        }
        return rfc3986Encode(segment);
    }

    /**
     * Builds a deterministic, lexicographically sorted RFC 3986 query string including a leading
     * {@code ?} when non-empty. Repeated values per key are also sorted lexicographically.
     */
    public static String buildQuery(Map<String, ?> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        List<String> keys = new ArrayList<>(params.size());
        for (String key : params.keySet()) {
            if (key == null || key.isBlank()) {
                throw new IllegalArgumentException("Query parameter keys must be non-null and non-blank.");
            }
            keys.add(key);
        }
        Collections.sort(keys);
        List<String> pairs = new ArrayList<>();
        for (String key : keys) {
            Object raw = params.get(key);
            if (raw == null) {
                continue;
            }
            List<String> values = new ArrayList<>();
            if (raw instanceof Collection<?> col) {
                for (Object item : col) {
                    if (item == null) {
                        continue;
                    }
                    String str = String.valueOf(item);
                    if (!str.isEmpty()) {
                        values.add(str);
                    }
                }
            } else {
                String str = String.valueOf(raw);
                if (!str.isEmpty()) {
                    values.add(str);
                }
            }
            Collections.sort(values);
            String encodedKey = rfc3986Encode(key);
            for (String value : values) {
                pairs.add(encodedKey + "=" + rfc3986Encode(value));
            }
        }
        return pairs.isEmpty() ? "" : "?" + String.join("&", pairs);
    }

    private static boolean isCanonicalUnixTimestamp(String value) {
        if (value == null || value.isEmpty() || value.length() > 19) {
            return false;
        }
        if (value.length() > 1 && value.charAt(0) == '0') {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean containsControlOrWhitespace(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    private static String rfc3986Encode(String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(bytes.length);
        for (byte raw : bytes) {
            int b = raw & 0xFF;
            boolean unreserved = (b >= 'a' && b <= 'z')
                    || (b >= 'A' && b <= 'Z')
                    || (b >= '0' && b <= '9')
                    || b == '-' || b == '.' || b == '_' || b == '~';
            if (unreserved) {
                out.append((char) b);
            } else {
                out.append('%');
                out.append(Character.toUpperCase(Character.forDigit(b >>> 4, 16)));
                out.append(Character.toUpperCase(Character.forDigit(b & 0x0F, 16)));
            }
        }
        return out.toString();
    }
}
