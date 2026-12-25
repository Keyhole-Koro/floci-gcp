package io.floci.gcp.services.iam.authorization;

import io.floci.gcp.services.iam.IamPrincipal;
import jakarta.enterprise.context.RequestScoped;

/** REST request credential, never a process-global or thread-local identity. */
@RequestScoped
public class IamRequestIdentity {
    private String authorization;
    private IamPrincipal signedUrlSigner;

    public String authorization() {
        return authorization;
    }

    public void setAuthorization(String authorization) {
        this.authorization = authorization;
    }

    /** The service account whose V4 signed URL signature this request carried and floci verified. */
    public IamPrincipal signedUrlSigner() {
        return signedUrlSigner;
    }

    public void setSignedUrlSigner(IamPrincipal signedUrlSigner) {
        this.signedUrlSigner = signedUrlSigner;
    }
}
