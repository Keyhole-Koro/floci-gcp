package io.floci.gcp.services.gcs;

import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.services.iam.IamService;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.config.EncoderConfig;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code verify-signed-urls} on, IAM authorization off. Expected statuses, codes and details were
 * observed on storage.googleapis.com on 2026-12-23 with URLs signed through IAM signBlob.
 */
@QuarkusTest
@TestProfile(GcsSignedUrlVerificationIntegrationTest.VerifyProfile.class)
class GcsSignedUrlVerificationIntegrationTest {

    private static final String PROJECT = "test-project";

    @Inject IamService iamService;
    @Inject GcsService gcsService;
    @Inject CredentialTokenService tokenService;

    private String bucket;
    private String email;
    private GcsV4TestSigner.Signer keyFile;

    @BeforeEach
    void setUp() throws Exception {
        bucket = "signed-" + UUID.randomUUID().toString().substring(0, 8);
        given().contentType("application/json").body(Map.of("name", bucket))
                .when().post("/storage/v1/b?project=" + PROJECT).then().statusCode(200);
        gcsService.putObject(bucket, "a.txt", "text/plain", "A".getBytes(), GcsCustomerEncryption.none(),
                "http://localhost:4588");
        gcsService.putObject(bucket, "b.txt", "text/plain", "B".getBytes(), GcsCustomerEncryption.none(),
                "http://localhost:4588");
        String accountId = "signer-" + UUID.randomUUID().toString().substring(0, 8);
        email = iamService.createServiceAccount(PROJECT, accountId, null, null).getEmail();
        keyFile = GcsV4TestSigner.userManagedKey(iamService, PROJECT, email);
    }

    @Test
    void userManagedKeySignatureServesTheObject() throws Exception {
        send().get(sign(read("a.txt"))).then().statusCode(200).body(equalTo("A"));
    }

    @Test
    void googleManagedKeySignatureServesTheObject() throws Exception {
        String url = GcsV4TestSigner.sign(GcsV4TestSigner.googleManagedKey(iamService, PROJECT, email), read("a.txt"));
        send().get(url).then().statusCode(200).body(equalTo("A"));
    }

    @Test
    void alteredSignatureIsRefusedWithWhatFlociSigned() throws Exception {
        String url = withSignature(sign(read("a.txt")), "00");
        send().get(url).then().statusCode(403)
                .body(containsString("<Code>SignatureDoesNotMatch</Code>"))
                .body(containsString("<Message>Access denied.</Message>"))
                .body(containsString("<StringToSign>GOOG4-RSA-SHA256\n"))
                .body(containsString("<CanonicalRequest>GET\n/" + bucket + "/a.txt\n"));
    }

    @Test
    void urlSignedForOneObjectDoesNotOpenAnother() throws Exception {
        String url = sign(read("a.txt")).replace("/a.txt?", "/b.txt?");
        send().get(url).then().statusCode(403).body(containsString("<Code>SignatureDoesNotMatch</Code>"));
    }

    @Test
    void urlSignedForGetCannotDelete() throws Exception {
        send().delete(sign(read("a.txt"))).then().statusCode(403)
                .body(containsString("<Code>SignatureDoesNotMatch</Code>"));
        assertTrue(gcsService.objectExists(bucket, "a.txt"));
    }

    @Test
    void headAcceptsASignatureForGetButGetRefusesOneForHead() throws Exception {
        send().head(sign(read("a.txt"))).then().statusCode(200);
        String forHead = sign(read("a.txt").withMethod("HEAD"));
        send().head(forHead).then().statusCode(200);
        send().get(forHead).then().statusCode(403).body(containsString("<Code>SignatureDoesNotMatch</Code>"));
    }

    @Test
    void signedHeadersMustBeSentAsSigned() throws Exception {
        String url = sign(read("a.txt").withHeaders(Map.of("x-goog-meta-color", "blue")));
        send().get(url).then().statusCode(400)
                .body(containsString("<Code>MalformedSecurityHeader</Code>"))
                .body(containsString("Header was included in signedheaders, but not in the request."))
                .body(containsString("<ParameterName>x-goog-meta-color</ParameterName>"));
        send().header("x-goog-meta-color", "red").get(url).then().statusCode(403);
        send().header("x-goog-meta-color", "  blue ").get(url).then().statusCode(200);
    }

    @Test
    void unsignedGoogHeaderIsRefused() throws Exception {
        send().header("x-goog-meta-extra", "1").get(sign(read("a.txt"))).then().statusCode(400)
                .body(containsString("<Code>MalformedSecurityHeader</Code>"))
                .body(containsString("Header must be signed."))
                .body(containsString("<ParameterName>x-goog-meta-extra</ParameterName>"));
    }

    @Test
    void uploadMustUseTheSignedContentType() throws Exception {
        GcsV4TestSigner.Request upload = read("up.bin").withMethod("PUT")
                .withHeaders(Map.of("content-type", "image/png"));
        String url = sign(upload);
        send().contentType("application/octet-stream").body(new byte[] {1, 2}).put(url).then().statusCode(403);
        assertFalse(gcsService.objectExists(bucket, "up.bin"));
        send().contentType("image/png").body(new byte[] {1, 2}).put(url).then().statusCode(200);
        assertTrue(gcsService.objectExists(bucket, "up.bin"));
    }

    @Test
    void expiryIsReportedOnlyOnceTheSignatureMatches() throws Exception {
        String expired = sign(read("a.txt").withSignedAt(Instant.now().minusSeconds(120), 60));
        send().get(expired).then().statusCode(400).body(containsString("<Code>ExpiredToken</Code>"));
        send().get(withSignature(expired, "00")).then().statusCode(403)
                .body(containsString("<Code>SignatureDoesNotMatch</Code>"));
    }

    @Test
    void urlIsUsableFromFifteenMinutesBeforeItsDate() throws Exception {
        send().get(sign(read("a.txt").withSignedAt(Instant.now().plusSeconds(600), 3600)))
                .then().statusCode(200);
        send().get(sign(read("a.txt").withSignedAt(Instant.now().plusSeconds(1200), 3600)))
                .then().statusCode(403)
                .body(containsString("<Code>AccessDenied</Code>"))
                .body(containsString("<Details>Request is not yet valid</Details>"));
    }

    @Test
    void disabledAccountSignsNothingUntilEnabledAgain() throws Exception {
        String url = sign(read("a.txt"));
        iamService.setServiceAccountDisabled(PROJECT, email, true);
        send().get(url).then().statusCode(403).body(containsString("<Code>SignatureDoesNotMatch</Code>"));
        iamService.setServiceAccountDisabled(PROJECT, email, false);
        send().get(url).then().statusCode(200);
    }

    @Test
    void unknownAccountIsRefused() throws Exception {
        GcsV4TestSigner.Request request = new GcsV4TestSigner.Request("nobody@" + PROJECT + ".iam.gserviceaccount.com",
                "GET", "/" + bucket + "/a.txt", host(), Instant.now(), 600, Map.of(), Map.of());
        send().get(GcsV4TestSigner.sign(keyFile, request)).then().statusCode(403)
                .body(containsString("<Code>SignatureDoesNotMatch</Code>"));
    }

    @Test
    void anotherAccountsKeyCannotSignForThisOne() throws Exception {
        String other = iamService.createServiceAccount(PROJECT, "signed-url-other", null, null).getEmail();
        GcsV4TestSigner.Signer otherKey = GcsV4TestSigner.userManagedKey(iamService, PROJECT, other);
        send().get(GcsV4TestSigner.sign(otherKey, read("a.txt"))).then().statusCode(403)
                .body(containsString("<Code>SignatureDoesNotMatch</Code>"));
    }

    @Test
    void malformedSignedUrlsAreRefusedBeforeTheSignature() throws Exception {
        String url = sign(read("a.txt"));
        send().get(url + "&X-Goog-Signature=00").then().statusCode(400)
                .body(containsString("<Code>ExcessHeaderValues</Code>"))
                .body(containsString("<Details>x-goog-signature</Details>"));
        send().get(url.substring(0, url.indexOf("&X-Goog-Signature="))).then().statusCode(400)
                .body(containsString("<Code>MissingSecurityHeader</Code>"))
                .body(containsString("Missing headers: x-goog-signature"));
        String today = url.substring(url.indexOf("X-Goog-Date=") + 12, url.indexOf("X-Goog-Date=") + 20);
        send().get(url.replace("%2F" + today + "%2F", "%2F20200101%2F")).then().statusCode(400)
                .body(containsString("<Code>MalformedSecurityHeader</Code>"))
                .body(containsString("Signature time must equal the credential scope time."));
        send().header("x-goog-meta-a", "1").get(url.replace("X-Goog-SignedHeaders=host", "X-Goog-SignedHeaders=x-goog-meta-a"))
                .then().statusCode(400)
                .body(containsString("Host header not signed."))
                .body(containsString("<ParameterName>host</ParameterName>"));
    }

    @Test
    void flociCredentialServesTheRequestWithoutCheckingItsSignedUrl() throws Exception {
        String bearer = "Bearer " + tokenService.mintImpersonatedToken(email, Instant.now().plusSeconds(600))
                .getTokenValue();
        send().header("Authorization", bearer).get(withSignature(sign(read("a.txt")), "00"))
                .then().statusCode(200).body(equalTo("A"));
    }

    @Test
    void hostSignedWithoutItsPortVerifiesForTheNodeClient() throws Exception {
        send().get(sign(read("a.txt").withHost("localhost"))).then().statusCode(200);
    }

    @Test
    void equivalentEncodingsOfTheObjectNameVerify() throws Exception {
        gcsService.putObject(bucket, "a b+c!.txt", "text/plain", "odd".getBytes(), GcsCustomerEncryption.none(),
                "http://localhost:4588");
        String url = sign(new GcsV4TestSigner.Request(email, "GET", "/" + bucket + "/a%20b%2Bc%21.txt", host(),
                Instant.now(), 600, Map.of(), Map.of()));
        send().get(url).then().statusCode(200).body(equalTo("odd"));
        send().get(url.replace("a%20b%2Bc%21.txt", "a%20b+c!.txt")).then().statusCode(200).body(equalTo("odd"));
    }

    @Test
    void responseOverrideParametersAreCoveredByTheSignature() throws Exception {
        String url = sign(read("a.txt").withExtraQuery(Map.of("response-content-type", "application/json")));
        send().get(url).then().statusCode(200).header("Content-Type", containsString("application/json"));
        send().get(url.replace("response-content-type=application%2Fjson", "response-content-type=text%2Fhtml"))
                .then().statusCode(403);
    }

    @Test
    void requestsWithoutSignedUrlParametersAreUnaffected() {
        send().get("/" + bucket + "/a.txt").then().statusCode(200).body(equalTo("A"));
    }

    @Test
    void hmacSignedUrlsAreNotVerified() {
        String date = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC).format(Instant.now());
        String url = "/" + bucket + "/a.txt?X-Goog-Algorithm=GOOG4-HMAC-SHA256&X-Goog-Credential=GOOG1EXAMPLE%2F"
                + date.substring(0, 8) + "%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=" + date
                + "&X-Goog-Expires=600&X-Goog-SignedHeaders=host&X-Goog-Signature=00";
        send().get(url).then().statusCode(200);
    }

    private GcsV4TestSigner.Request read(String object) {
        return GcsV4TestSigner.Request.get(email, "/" + bucket + "/" + object, host());
    }

    private String sign(GcsV4TestSigner.Request request) throws Exception {
        return GcsV4TestSigner.sign(keyFile, request);
    }

    private static String withSignature(String url, String signature) {
        return url.substring(0, url.indexOf("&X-Goog-Signature=") + "&X-Goog-Signature=".length()) + signature;
    }

    private static String host() {
        return "localhost:" + RestAssured.port;
    }

    /** Sends the URL as built, and a content type without the charset RestAssured would add to it. */
    private static RequestSpecification send() {
        return given().urlEncodingEnabled(false)
                .config(RestAssured.config().encoderConfig(
                        EncoderConfig.encoderConfig().appendDefaultContentCharsetToContentTypeIfUndefined(false)))
                .when();
    }

    /** V4 signed URL signatures verified on the GCS XML API, IAM authorization left disabled. */
    public static class VerifyProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-gcp.services.gcs.verify-signed-urls", "true");
        }
    }
}
