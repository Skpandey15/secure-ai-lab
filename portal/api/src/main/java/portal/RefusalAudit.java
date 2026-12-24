package portal;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * I7: every refusal is written down in one place, so a new endpoint cannot forget to. Someone trying
 * other people's order numbers or bad files shows up as a row of refusals under their own name.
 * Not a bean: it belongs only inside the security chain.
 */
class RefusalAudit extends OncePerRequestFilter {
    private final AuditLog audit;

    RefusalAudit(AuditLog audit) {
        this.audit = audit;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        chain.doFilter(request, response);
        int status = response.getStatus();
        if (status < 400) {
            return;
        }
        var user = SecurityContextHolder.getContext().getAuthentication();
        boolean signedIn = user != null && user.isAuthenticated() && !(user instanceof AnonymousAuthenticationToken);
        // Anonymous 401s are everyday noise; an anonymous 403 is a forged or missing CSRF token
        if (signedIn || status == 403) {
            audit.record(signedIn ? user.getName() : "anonymous", status == 403 ? "ACCESS_DENIED" : "REFUSED",
                    status + " " + request.getMethod() + " " + request.getRequestURI());
        }
    }
}
