package portal;

import java.security.cert.X509Certificate;
import javax.security.auth.x500.X500Principal;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/**
 * TLS has already proved that the certificate comes from our authority. That is not enough: every
 * service has such a certificate. This checks that the caller is the one service allowed to call us.
 */
final class ServiceIdentity {
    private ServiceIdentity() {}

    static AuthorizationManager<RequestAuthorizationContext> only(String commonName) {
        var expected = new X500Principal("CN=" + commonName);
        return (authentication, context) -> new AuthorizationDecision(isFrom(context.getRequest(), expected));
    }

    private static boolean isFrom(HttpServletRequest request, X500Principal expected) {
        return request.getAttribute("jakarta.servlet.request.X509Certificate") instanceof X509Certificate[] chain
                && chain.length > 0 && expected.equals(chain[0].getSubjectX500Principal());
    }
}
