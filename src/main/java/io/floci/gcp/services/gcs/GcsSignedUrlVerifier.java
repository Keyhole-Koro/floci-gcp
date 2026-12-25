package io.floci.gcp.services.gcs;

import io.floci.gcp.config.EmulatorConfig;
import io.floci.gcp.services.iam.IamPrincipal;
import io.floci.gcp.services.iam.IamPrincipalResolver;
import io.floci.gcp.services.iam.IamService;
import io.floci.gcp.services.iam.authorization.IamIdentityKind;
import io.floci.gcp.services.iam.authorization.IamRequestIdentity;
import io.floci.gcp.services.iam.model.StoredServiceAccount;
import io.vertx.core.MultiMap;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.HostAndPort;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import org.jboss.logging.Logger;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Checks V4 signed URLs on the XML API. With {@code floci-gcp.services.gcs.verify-signed-urls} off
 * only expiry is checked; on, a GOOG4-RSA-SHA256 signature must verify against a key floci holds for
 * the service account in {@code X-Goog-Credential}, and a verified URL acts as that account.
 *
 * <p>Order and errors follow live GCS, probed on 2026-12-23: format errors (400) come first, then the
 * signature (403 SignatureDoesNotMatch), then the validity window, so an expired URL with a wrong
 * signature reports the signature. A request whose {@code Authorization} header holds a valid
 * credential is served by that credential and its signed URL is not checked at all; an
 * unrecognized bearer token is ignored instead.
 */
@ApplicationScoped
public class GcsSignedUrlVerifier {

    private static final Logger LOG = Logger.getLogger(GcsSignedUrlVerifier.class);
    private static final String RSA_ALGORITHM = "GOOG4-RSA-SHA256";
    private static final String HMAC_ALGORITHM = "GOOG4-HMAC-SHA256";
    private static final String ALGORITHM = "X-Goog-Algorithm";
    private static final String CREDENTIAL = "X-Goog-Credential";
    private static final String DATE = "X-Goog-Date";
    private static final String EXPIRES = "X-Goog-Expires";
    private static final String SIGNED_HEADERS = "X-Goog-SignedHeaders";
    private static final List<String> PARAMETERS = List.of(
            ALGORITHM, CREDENTIAL, DATE, EXPIRES, SIGNED_HEADERS, GcsSignedUrlCanonicalRequest.SIGNATURE_PARAMETER);
    // Signatures "are usable from 15 minutes prior to the active datetime"
    // (https://cloud.google.com/storage/docs/authentication/signatures); live GCS refused 20 minutes.
    private static final Duration EARLY_USE = Duration.ofMinutes(15);
    private static final String INVALID_ARGUMENT = "Invalid argument.";
    private static final String MALFORMED_HEADER = "Your request has a malformed header. ";

    private final EmulatorConfig config;
    private final IamService iamService;
    private final IamPrincipalResolver principalResolver;
    private final IamRequestIdentity identity;

    @Inject
    public GcsSignedUrlVerifier(EmulatorConfig config, IamService iamService,
            IamPrincipalResolver principalResolver, IamRequestIdentity identity) {
        this.config = config;
        this.iamService = iamService;
        this.principalResolver = principalResolver;
        this.identity = identity;
    }

    public void check(UriInfo uriInfo, HttpServerRequest request, String authorization) {
        if (!config.services().gcs().verifySignedUrls()) {
            GcsSignedUrl.checkNotExpired(uriInfo);
            return;
        }
        verify(uriInfo, SignedRequest.of(request), authorization, Instant.now())
                .ifPresent(email -> identity.setSignedUrlSigner(IamPrincipal.serviceAccount(email)));
    }

    /** Returns the signing account of a verified URL, or empty when the request is not signed this way. */
    Optional<String> verify(UriInfo uriInfo, SignedRequest request, String authorization, Instant now) {
        Map<String, List<String>> parameters = signedUrlParameters(request.rawQuery());
        if (parameters.isEmpty() || servedByCredential(authorization)) {
            return Optional.empty();
        }
        if (HMAC_ALGORITHM.equals(first(parameters, ALGORITHM))) {
            // floci keeps no HMAC secret (GcsHmacKeyService), so an HMAC signature cannot be checked.
            GcsSignedUrl.checkNotExpired(uriInfo);
            return Optional.empty();
        }
        requireOneValueEach(parameters);
        String signedDate = first(parameters, DATE);
        Instant signedAt = GcsSignedUrl.signedAt(signedDate);
        long ttlSeconds = GcsSignedUrl.ttlSeconds(first(parameters, EXPIRES));
        Credential credential = Credential.parse(first(parameters, CREDENTIAL));
        if (!credential.date().equals(signedDate.substring(0, 8))) {
            throw malformed("Signature time must equal the credential scope time.",
                    GcsSignedUrlCanonicalRequest.SIGNATURE_PARAMETER.toLowerCase(Locale.ROOT));
        }
        TreeSet<String> signedHeaders = signedHeaderNames(first(parameters, SIGNED_HEADERS), request);

        List<Candidate> candidates = candidates(request, signedHeaders, signedDate, credential);
        String algorithm = first(parameters, ALGORITHM);
        String signature = first(parameters, GcsSignedUrlCanonicalRequest.SIGNATURE_PARAMETER);
        if (!RSA_ALGORITHM.equals(algorithm) || !verifies(credential.email(), signature, candidates, now)) {
            LOG.debugf("V4 signed URL signature for %s did not verify", credential.email());
            Candidate primary = candidates.getFirst();
            throw new GcsXmlException(GcsXmlErrorResponse.signatureDoesNotMatch(
                    primary.stringToSign(), primary.canonicalRequest()));
        }
        if (now.isBefore(signedAt.minus(EARLY_USE))) {
            throw new GcsXmlException(GcsXmlErrorResponse.of(Response.Status.FORBIDDEN.getStatusCode(),
                    "AccessDenied", "Access denied.", "Request is not yet valid", null));
        }
        GcsSignedUrl.requireNotExpired(signedAt, ttlSeconds, now);
        return Optional.of(credential.email());
    }

    private boolean servedByCredential(String authorization) {
        IamIdentityKind kind = principalResolver.resolve(authorization).kind();
        return kind != IamIdentityKind.ANONYMOUS && kind != IamIdentityKind.EXTERNAL;
    }

    private static Map<String, List<String>> signedUrlParameters(String rawQuery) {
        Map<String, List<String>> found = new LinkedHashMap<>();
        if (rawQuery == null) {
            return found;
        }
        for (String parameter : rawQuery.split("&")) {
            int equals = parameter.indexOf('=');
            String name = GcsSignedUrlCanonicalRequest.decodeQueryComponent(
                    equals < 0 ? parameter : parameter.substring(0, equals));
            for (String known : PARAMETERS) {
                if (known.equalsIgnoreCase(name)) {
                    String value = equals < 0 ? ""
                            : GcsSignedUrlCanonicalRequest.decodeQueryComponent(parameter.substring(equals + 1));
                    found.computeIfAbsent(known, ignored -> new ArrayList<>()).add(value);
                }
            }
        }
        return found;
    }

    private static void requireOneValueEach(Map<String, List<String>> parameters) {
        for (String name : PARAMETERS) {
            List<String> values = parameters.get(name);
            if (values != null && values.size() > 1) {
                throw new GcsXmlException(GcsXmlErrorResponse.of(Response.Status.BAD_REQUEST.getStatusCode(),
                        "ExcessHeaderValues", INVALID_ARGUMENT, name.toLowerCase(Locale.ROOT), null));
            }
        }
        for (String name : PARAMETERS) {
            if (!parameters.containsKey(name)) {
                // Live GCS names a missing X-Goog-Date only as "Date".
                String details = name.equals(DATE) ? "Date"
                        : "Your request was missing a required header. Missing headers: " + name.toLowerCase(Locale.ROOT);
                throw new GcsXmlException(GcsXmlErrorResponse.of(Response.Status.BAD_REQUEST.getStatusCode(),
                        "MissingSecurityHeader", INVALID_ARGUMENT, details, null));
            }
        }
    }

    private static TreeSet<String> signedHeaderNames(String signedHeaders, SignedRequest request) {
        TreeSet<String> names = new TreeSet<>();
        for (String name : signedHeaders.split(";")) {
            String lower = name.trim().toLowerCase(Locale.ROOT);
            if (!lower.isEmpty()) {
                names.add(lower);
            }
        }
        if (!names.contains("host")) {
            throw malformed(MALFORMED_HEADER + "Host header not signed.", "host");
        }
        for (String name : names) {
            if (!name.equals("host") && request.headers().getAll(name).isEmpty()) {
                throw malformed(MALFORMED_HEADER + "Header was included in signedheaders, but not in the request.", name);
            }
        }
        for (String name : request.headers().names()) {
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.startsWith("x-goog-") && !lower.equals(GcsSignedUrlCanonicalRequest.CONTENT_SHA256_HEADER)
                    && !names.contains(lower)) {
                throw malformed(MALFORMED_HEADER + "Header must be signed.", lower);
            }
        }
        return names;
    }

    /**
     * A HEAD request also verifies against a signature made for GET (live GCS serves it; the reverse
     * fails). A host with a port also verifies without it: the Node.js client signs only the host
     * name, as the shared conformance case for {@code http://localhost:8080} expects, while live GCS
     * keeps any non-default port. That fallback is floci's own.
     */
    private static List<Candidate> candidates(SignedRequest request, TreeSet<String> signedHeaders,
            String signedDate, Credential credential) {
        List<String> methods = request.method().equals("HEAD") ? List.of("HEAD", "GET") : List.of(request.method());
        String host = GcsSignedUrlCanonicalRequest.host(request.host(), request.port(), request.scheme());
        String hostName = GcsSignedUrlCanonicalRequest.host(request.host(), -1, request.scheme());
        List<String> hosts = host.equals(hostName) ? List.of(host) : List.of(host, hostName);
        List<Candidate> candidates = new ArrayList<>();
        for (String method : methods) {
            for (String hostValue : hosts) {
                SortedMap<String, String> headers = new TreeMap<>();
                for (String name : signedHeaders) {
                    headers.put(name, name.equals("host") ? hostValue
                            : GcsSignedUrlCanonicalRequest.headerValue(request.headers().getAll(name)));
                }
                String canonicalRequest = GcsSignedUrlCanonicalRequest.build(
                        method, request.rawPath(), request.rawQuery(), headers);
                candidates.add(new Candidate(canonicalRequest, GcsSignedUrlCanonicalRequest.stringToSign(
                        RSA_ALGORITHM, signedDate, credential.scope(), canonicalRequest)));
            }
        }
        return candidates;
    }

    /**
     * The URL names no key, so every valid key of the account is tried, as for the jwt-bearer
     * assertion. Live GCS refused the URLs of a disabled account at once and accepted them again once
     * it was re-enabled, so a disabled account verifies nothing whatever the IAM mode.
     */
    private boolean verifies(String email, String signatureHex, List<Candidate> candidates, Instant now) {
        if (iamService.findServiceAccount(email).map(StoredServiceAccount::isDisabled).orElse(true)) {
            return false;
        }
        Optional<IamService.AccountKeys> keys = iamService.publicKeys(email, now);
        byte[] signature = hexBytes(signatureHex);
        if (keys.isEmpty() || signature == null) {
            return false;
        }
        for (Candidate candidate : candidates) {
            byte[] signed = candidate.stringToSign().getBytes(StandardCharsets.UTF_8);
            for (PublicKey key : keys.get().keys().values()) {
                if (verifies(key, signed, signature)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean verifies(PublicKey key, byte[] signed, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(key);
            verifier.update(signed);
            return verifier.verify(signature);
        } catch (GeneralSecurityException expected) {
            // A signature of the wrong length for this key, for one, is simply not a match.
            return false;
        }
    }

    private static byte[] hexBytes(String hex) {
        try {
            return HexFormat.of().parseHex(hex);
        } catch (IllegalArgumentException expected) {
            // Not hex at all, so it cannot match; live GCS answers SignatureDoesNotMatch here too.
            return null;
        }
    }

    private static String first(Map<String, List<String>> parameters, String name) {
        List<String> values = parameters.get(name);
        return values == null || values.isEmpty() ? null : values.getFirst();
    }

    private static GcsXmlException malformed(String details, String parameterName) {
        return new GcsXmlException(GcsXmlErrorResponse.of(Response.Status.BAD_REQUEST.getStatusCode(),
                "MalformedSecurityHeader", INVALID_ARGUMENT, details, parameterName));
    }

    /** The request as the client sent it, before any JAX-RS filter rewrote its URI. */
    record SignedRequest(String method, String scheme, String host, int port, String rawPath, String rawQuery,
            MultiMap headers) {

        static SignedRequest of(HttpServerRequest request) {
            HostAndPort authority = request.authority();
            return new SignedRequest(request.method().name(), request.scheme(),
                    authority == null ? "" : authority.host(), authority == null ? -1 : authority.port(),
                    request.path(), request.query(), request.headers());
        }
    }

    private record Candidate(String canonicalRequest, String stringToSign) {}

    /** {@code {email}/{date}/{location}/{service}/{request type}}; live GCS takes any location. */
    private record Credential(String email, String date, String scope) {

        static Credential parse(String value) {
            String[] parts = value.split("/", -1);
            if (parts.length != 5) {
                throw malformed(MALFORMED_HEADER + "Credential scope string has invalid format.", "Credential");
            }
            return new Credential(parts[0], parts[1], value.substring(parts[0].length() + 1));
        }
    }
}
