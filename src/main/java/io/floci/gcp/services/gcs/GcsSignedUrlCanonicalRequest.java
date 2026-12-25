package io.floci.gcp.services.gcs;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.SortedMap;
import java.util.regex.Pattern;

/**
 * Rebuilds a V4 canonical request from a request as received, normalizing it the way Cloud Storage
 * does. Probed on storage.googleapis.com on 2026-12-23: a SignatureDoesNotMatch body echoes the
 * canonical request GCS built, and valid signatures still verified after the path, query and header
 * values were rewritten into the equivalent forms below.
 *
 * <ul>
 *   <li>Path and query: percent-decoded, then re-encoded so that only {@code A-Z a-z 0-9 - . _ ~}
 *       stay literal, with upper-case hex ({@code a%41b} becomes {@code aAb}, {@code a+b} in a path
 *       becomes {@code a%2Bb}). {@code /} separates path segments while {@code %2F} stays encoded;
 *       {@code +} in a query means a space. A {@code %} not followed by two hex digits is kept.</li>
 *   <li>Query: {@code X-Goog-Signature} left out, a parameter without {@code =} gets an empty value,
 *       and parameters are sorted by name, then by value.</li>
 *   <li>Headers: names lower-cased, each value trimmed with inner runs of spaces and tabs collapsed
 *       to one space, repeated headers joined with {@code ,} in request order.</li>
 *   <li>Host: lower-cased, with the scheme's default port dropped and any other port kept.</li>
 * </ul>
 */
final class GcsSignedUrlCanonicalRequest {

    static final String SIGNATURE_PARAMETER = "X-Goog-Signature";
    static final String CONTENT_SHA256_HEADER = "x-goog-content-sha256";
    private static final String UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD";
    private static final Pattern INNER_WHITESPACE = Pattern.compile("[ \\t]+");
    private static final char[] UPPER_HEX = "0123456789ABCDEF".toCharArray();

    private GcsSignedUrlCanonicalRequest() {
    }

    /**
     * {@code headers} maps each signed header's lower-case name to its canonical value. A signed
     * {@code x-goog-content-sha256} replaces {@code UNSIGNED-PAYLOAD} on the payload line, as the
     * shared V4 signing conformance cases expect.
     */
    static String build(String method, String rawPath, String rawQuery, SortedMap<String, String> headers) {
        StringBuilder request = new StringBuilder()
                .append(method).append('\n')
                .append(path(rawPath)).append('\n')
                .append(query(rawQuery)).append('\n');
        headers.forEach((name, value) -> request.append(name).append(':').append(value).append('\n'));
        return request.append('\n')
                .append(String.join(";", headers.keySet())).append('\n')
                .append(headers.getOrDefault(CONTENT_SHA256_HEADER, UNSIGNED_PAYLOAD))
                .toString();
    }

    static String stringToSign(String algorithm, String signedDate, String credentialScope, String canonicalRequest) {
        return algorithm + '\n' + signedDate + '\n' + credentialScope + '\n' + sha256Hex(canonicalRequest);
    }

    static String path(String rawPath) {
        return encode(rawPath == null || rawPath.isEmpty() ? "/" : rawPath, false);
    }

    static String query(String rawQuery) {
        List<String[]> parameters = new ArrayList<>();
        if (rawQuery != null) {
            for (String parameter : rawQuery.split("&")) {
                if (parameter.isEmpty()) {
                    continue;
                }
                int equals = parameter.indexOf('=');
                String name = encode(equals < 0 ? parameter : parameter.substring(0, equals), true);
                if (name.equalsIgnoreCase(SIGNATURE_PARAMETER)) {
                    continue;
                }
                String value = equals < 0 ? "" : encode(parameter.substring(equals + 1), true);
                parameters.add(new String[] {name, value});
            }
        }
        parameters.sort(Comparator.<String[], String>comparing(parameter -> parameter[0])
                .thenComparing(parameter -> parameter[1]));
        List<String> joined = new ArrayList<>(parameters.size());
        for (String[] parameter : parameters) {
            joined.add(parameter[0] + "=" + parameter[1]);
        }
        return String.join("&", joined);
    }

    static String headerValue(List<String> values) {
        List<String> normalized = new ArrayList<>(values.size());
        for (String value : values) {
            normalized.add(INNER_WHITESPACE.matcher(value.trim()).replaceAll(" "));
        }
        return String.join(",", normalized);
    }

    static String host(String host, int port, String scheme) {
        String lower = host == null ? "" : host.toLowerCase(Locale.ROOT);
        if (port < 0 || port == defaultPort(scheme)) {
            return lower;
        }
        return lower + ":" + port;
    }

    /** Decodes a query component: {@code +} is a space and a malformed escape is kept as typed. */
    static String decodeQueryComponent(String raw) {
        byte[] bytes = raw.getBytes(StandardCharsets.UTF_8);
        byte[] decoded = new byte[bytes.length];
        int length = 0;
        for (int i = 0; i < bytes.length; i++) {
            int escaped = bytes[i] == '%' ? escapedByte(bytes, i) : -1;
            if (escaped >= 0) {
                decoded[length++] = (byte) escaped;
                i += 2;
            } else {
                decoded[length++] = bytes[i] == '+' ? (byte) ' ' : bytes[i];
            }
        }
        return new String(decoded, 0, length, StandardCharsets.UTF_8);
    }

    private static int defaultPort(String scheme) {
        return "https".equalsIgnoreCase(scheme) ? 443 : 80;
    }

    private static String encode(String raw, boolean queryComponent) {
        byte[] bytes = raw.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(bytes.length + 16);
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xFF;
            if (value == '/' && !queryComponent) {
                out.append('/');
            } else if (value == '+' && queryComponent) {
                out.append("%20");
            } else if (value == '%') {
                int escaped = escapedByte(bytes, i);
                if (escaped < 0) {
                    out.append('%');
                } else {
                    appendEncoded(out, escaped);
                    i += 2;
                }
            } else {
                appendEncoded(out, value);
            }
        }
        return out.toString();
    }

    private static int escapedByte(byte[] bytes, int percent) {
        if (percent + 2 >= bytes.length) {
            return -1;
        }
        int high = Character.digit(bytes[percent + 1], 16);
        int low = Character.digit(bytes[percent + 2], 16);
        return high < 0 || low < 0 ? -1 : (high << 4) | low;
    }

    private static void appendEncoded(StringBuilder out, int value) {
        if ((value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9')
                || value == '-' || value == '.' || value == '_' || value == '~') {
            out.append((char) value);
            return;
        }
        out.append('%').append(UPPER_HEX[value >> 4]).append(UPPER_HEX[value & 0x0F]);
    }

    private static String sha256Hex(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }
}
