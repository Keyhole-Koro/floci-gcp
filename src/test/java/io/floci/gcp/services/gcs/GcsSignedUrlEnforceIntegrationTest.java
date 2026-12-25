package io.floci.gcp.services.gcs;

import io.floci.gcp.services.credentials.CredentialTokenService;
import io.floci.gcp.services.iam.IamService;
import io.floci.gcp.services.iam.model.StoredPolicy;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code verify-signed-urls} with IAM enforcement: a verified URL is evaluated as its signer. Live GCS,
 * probed on 2026-12-23, evaluated the signer's permissions when the URL was used (a revoked role
 * refused an existing URL at once), let {@code allUsers} bindings apply to it, served a request with a
 * valid bearer token as that token's identity, and ignored an unrecognized bearer token.
 */
@QuarkusTest
@TestProfile(GcsSignedUrlEnforceIntegrationTest.VerifyAndEnforceProfile.class)
class GcsSignedUrlEnforceIntegrationTest {

    private static final String PROJECT = "test-project";

    @Inject IamService iamService;
    @Inject GcsService gcsService;
    @Inject CredentialTokenService tokenService;

    private String bucket;
    private String reader;
    private String outsider;

    @BeforeEach
    void setUp() {
        bucket = "signed-iam-" + UUID.randomUUID().toString().substring(0, 8);
        given().contentType("application/json").body(Map.of("name", bucket))
                .when().post("/storage/v1/b?project=" + PROJECT).then().statusCode(200);
        gcsService.putObject(bucket, "a.txt", "text/plain", "A".getBytes(), GcsCustomerEncryption.none(),
                "http://localhost:4588");
        reader = createAccount("reader");
        outsider = createAccount("outsider");
    }

    @Test
    void verifiedUrlActsAsItsSigner() throws Exception {
        setPolicy(binding("roles/storage.objectViewer", "serviceAccount:" + reader));
        send().get(sign(reader, "GET", "a.txt")).then().statusCode(200).body(equalTo("A"));
        send().contentType("text/plain").body("new").put(sign(reader, "PUT", "new.txt")).then().statusCode(403)
                .body(containsString("<Code>AccessDenied</Code>"));
        send().delete(sign(reader, "DELETE", "a.txt")).then().statusCode(403)
                .body(containsString("<Code>AccessDenied</Code>"));
        assertFalse(gcsService.objectExists(bucket, "new.txt"));
        assertTrue(gcsService.objectExists(bucket, "a.txt"));
    }

    @Test
    void signerWithoutPermissionIsDeniedRatherThanMismatched() throws Exception {
        send().get(sign(outsider, "GET", "a.txt")).then().statusCode(403)
                .body(containsString("<Code>AccessDenied</Code>"));
    }

    @Test
    void allUsersBindingAppliesToTheSigner() throws Exception {
        setPolicy(binding("roles/storage.objectViewer", "allUsers"));
        send().get(sign(outsider, "GET", "a.txt")).then().statusCode(200).body(equalTo("A"));
    }

    @Test
    void revokingTheSignerRoleRefusesItsExistingUrl() throws Exception {
        setPolicy(binding("roles/storage.objectViewer", "serviceAccount:" + reader));
        String url = sign(reader, "GET", "a.txt");
        send().get(url).then().statusCode(200);
        setPolicy();
        send().get(url).then().statusCode(403).body(containsString("<Code>AccessDenied</Code>"));
    }

    @Test
    void flociCredentialTakesPrecedenceOverTheSignedUrl() throws Exception {
        setPolicy(binding("roles/storage.objectViewer", "serviceAccount:" + reader));
        String outsiderToken = "Bearer " + tokenService.mintImpersonatedToken(outsider, Instant.now().plusSeconds(600))
                .getTokenValue();
        send().header("Authorization", outsiderToken).get(sign(reader, "GET", "a.txt")).then().statusCode(403)
                .body(containsString("<Code>AccessDenied</Code>"));
    }

    @Test
    void unrecognizedBearerTokenLeavesTheSignedUrlInCharge() throws Exception {
        setPolicy(binding("roles/storage.objectViewer", "serviceAccount:" + reader));
        send().header("Authorization", "Bearer bogus").get(sign(reader, "GET", "a.txt"))
                .then().statusCode(200).body(equalTo("A"));
        send().header("Authorization", "Bearer bogus").get(sign(outsider, "GET", "a.txt"))
                .then().statusCode(403).body(containsString("<Code>AccessDenied</Code>"));
    }

    private String createAccount(String prefix) {
        String accountId = prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
        return iamService.createServiceAccount(PROJECT, accountId, null, null).getEmail();
    }

    private String sign(String email, String method, String object) throws Exception {
        GcsV4TestSigner.Request request = GcsV4TestSigner.Request
                .get(email, "/" + bucket + "/" + object, "localhost:" + RestAssured.port).withMethod(method);
        return GcsV4TestSigner.sign(GcsV4TestSigner.googleManagedKey(iamService, PROJECT, email), request);
    }

    private static Map<String, Object> binding(String role, String member) {
        return Map.of("role", role, "members", List.of(member));
    }

    @SafeVarargs
    private void setPolicy(Map<String, Object>... bindings) {
        StoredPolicy policy = new StoredPolicy();
        policy.setBindings(new ArrayList<>(List.of(bindings)));
        iamService.setPolicy("buckets/" + bucket, policy);
    }

    private static RequestSpecification send() {
        return given().urlEncodingEnabled(false)
                .config(RestAssured.config().encoderConfig(
                        EncoderConfig.encoderConfig().appendDefaultContentCharsetToContentTypeIfUndefined(false)))
                .when();
    }

    /** V4 signed URL signatures verified on the GCS XML API, with IAM authorization enforced. */
    public static class VerifyAndEnforceProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "floci-gcp.services.gcs.verify-signed-urls", "true",
                    "floci-gcp.services.iam.authorization-mode", "enforce");
        }
    }
}
