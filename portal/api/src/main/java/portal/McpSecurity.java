package portal;

import java.io.IOException;
import java.util.List;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The MCP endpoint has its own rules: outside agents have no browser, so no cookie is accepted, only
 * a token that Keycloak issued for this server (ASI03).
 */
@Configuration
@Profile("!vulnerable")
class McpSecurity {
    static final String AUDIENCE = "portal-mcp";

    @Bean
    @Order(1)
    SecurityFilterChain mcpChain(HttpSecurity http, AuditLog audit, AgentStop agents, SslBundles bundles,
            @Value("${portal.public-url}") String publicUrl, @Value("${portal.allowed-caller}") String caller)
            throws Exception {
        var issuer = publicUrl + "/auth/realms/portal";
        var decoder = NimbusJwtDecoder
                .withJwkSetUri("https://keycloak:8443/auth/realms/portal/protocol/openid-connect/certs")
                .restOperations(new RestTemplate(KeycloakClientConfig.mutualTls(bundles)))
                .build();
        // Signature, issuer, expiry, and "this token was meant for me": a token for another app is refused
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(issuer),
                new JwtClaimValidator<List<String>>("aud", audience -> audience != null && audience.contains(AUDIENCE))));

        var customer = AuthorizationManagers.allOf(ServiceIdentity.only(caller),
                AuthorityAuthorizationManager.<RequestAuthorizationContext>hasRole("CUSTOMER"));

        return http.securityMatcher("/mcp")
                .authorizeHttpRequests(a -> a.anyRequest().access(customer))
                // CSRF protection stays on; Spring exempts only requests that carry a bearer token, which a
                // browser never adds by itself. Without a token a POST is refused (403).
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .oauth2ResourceServer(o -> o.jwt(j -> j.decoder(decoder)
                        .jwtAuthenticationConverter(McpSecurity::asCustomerOnly)))
                .addFilterAfter(new RefusalAudit(audit), SecurityContextHolderFilter.class)
                .addFilterBefore(originCheck(publicUrl), BearerTokenAuthenticationFilter.class)
                .addFilterAfter(stopCheck(agents), BearerTokenAuthenticationFilter.class)
                .build();
    }

    /**
     * An agent gets less than the person it works for: only the CUSTOMER role, whatever else the token
     * says. A support agent's token cannot approve anything here.
     */
    private static JwtAuthenticationToken asCustomerOnly(Jwt token) {
        List<String> roles = token.getClaimAsStringList("roles");
        var granted = roles != null && roles.contains("CUSTOMER")
                ? List.of(new SimpleGrantedAuthority("ROLE_CUSTOMER")) : List.<SimpleGrantedAuthority>of();
        return new JwtAuthenticationToken(token, granted, token.getClaimAsString("preferred_username"));
    }

    /** A web page that reaches this server (for example by DNS rebinding) sends its own Origin. */
    private static OncePerRequestFilter originCheck(String publicUrl) {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                var origin = request.getHeader("Origin");
                if (origin != null && !origin.equals(publicUrl)) {
                    response.sendError(403);
                    return;
                }
                chain.doFilter(request, response);
            }
        };
    }

    private static OncePerRequestFilter stopCheck(AgentStop agents) {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                var user = SecurityContextHolder.getContext().getAuthentication();
                if (user != null && agents.isStopped(user.getName())) {
                    response.sendError(403);
                    return;
                }
                chain.doFilter(request, response);
            }
        };
    }
}
