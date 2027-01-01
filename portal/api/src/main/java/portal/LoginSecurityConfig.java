package portal;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.mapping.GrantedAuthoritiesMapper;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.core.oidc.user.OidcUserAuthority;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/**
 * Deny by default. Every listed path needs the proxy's certificate (the calling service), and
 * anything private also needs a logged-in user with the right role (the person).
 */
@Configuration
@Profile("!vulnerable")
class LoginSecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http, ClientRegistrationRepository clients, AuditLog audit,
            @Value("${portal.allowed-caller}") String caller) throws Exception {
        var proxy = ServiceIdentity.only(caller);
        var customer = AuthorizationManagers.allOf(proxy, AuthorityAuthorizationManager.<RequestAuthorizationContext>hasRole("CUSTOMER"));
        var support = AuthorizationManagers.allOf(proxy, AuthorityAuthorizationManager.<RequestAuthorizationContext>hasRole("SUPPORT"));
        var anyUser = AuthorizationManagers.allOf(proxy, AuthorityAuthorizationManager.<RequestAuthorizationContext>hasAnyRole("CUSTOMER", "SUPPORT"));

        var pkce = new DefaultOAuth2AuthorizationRequestResolver(clients, "/oauth2/authorization");
        pkce.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());

        return http
                .authorizeHttpRequests(a -> a
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/products", "/api/health", "/api/csrf").access(proxy)
                        .requestMatchers(HttpMethod.GET, "/api/me").access(anyUser)
                        .requestMatchers(HttpMethod.GET, "/api/orders", "/api/orders/*").access(customer)
                        .requestMatchers(HttpMethod.POST, "/api/refunds").access(customer)
                        .requestMatchers(HttpMethod.POST, "/api/chat").access(customer)
                        .requestMatchers(HttpMethod.GET, "/api/chat/history").access(customer)
                        .requestMatchers("/api/documents", "/api/documents/import").access(anyUser)
                        .requestMatchers(HttpMethod.POST, "/api/agent/stop", "/api/agent/allow").access(anyUser)
                        .requestMatchers("/api/support/**").access(support)
                        .anyRequest().denyAll())
                // B3: the SPA reads the token from a cookie and must send it back in a header
                .csrf(c -> c.spa())
                .oauth2Login(o -> o
                        .authorizationEndpoint(e -> e.authorizationRequestResolver(pkce))
                        .userInfoEndpoint(u -> u.userAuthoritiesMapper(roles()))
                        .successHandler((request, response, user) -> {
                            audit.record(user.getName(), "LOGIN", "session started");
                            response.sendRedirect("/");
                        })
                        .failureHandler((request, response, e) -> {
                            audit.record("unknown", "LOGIN_FAILED", e.getClass().getSimpleName());
                            response.sendRedirect("/?login=failed");
                        }))
                .logout(l -> l.logoutSuccessHandler((request, response, user) -> {
                    if (user != null) {
                        audit.record(user.getName(), "LOGOUT", "session ended");
                    }
                    response.setStatus(204);
                }))
                .addFilterAfter(new RefusalAudit(audit), SecurityContextHolderFilter.class)
                .exceptionHandling(e -> e
                        // An API answers 401, it does not redirect to a login page
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED))
                        .accessDeniedHandler((request, response, denied) -> response.sendError(403)))
                .build();
    }

    /** Turns the "roles" claim of the verified ID token into Spring roles. */
    private static GrantedAuthoritiesMapper roles() {
        return granted -> {
            var result = new ArrayList<GrantedAuthority>(granted);
            for (GrantedAuthority authority : granted) {
                if (authority instanceof OidcUserAuthority oidc) {
                    List<String> names = oidc.getIdToken().getClaimAsStringList("roles");
                    if (names != null) {
                        names.forEach(name -> result.add(new SimpleGrantedAuthority("ROLE_" + name)));
                    }
                }
            }
            return result;
        };
    }
}
