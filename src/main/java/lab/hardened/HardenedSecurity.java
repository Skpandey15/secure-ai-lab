package lab.hardened;

import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@Profile("!vulnerable")
class HardenedSecurity {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        // CSRF protection is off because this is a stateless API whose POST endpoints accept only JSON,
        // which another site cannot send without a CORS preflight. Keep it on for cookie sessions.
        return http.csrf(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a
                        // Without this, validation errors forwarded to /error come back as 403
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/refunds/*/approve").hasRole("SUPPORT")
                        .requestMatchers("/api/chat").hasRole("CUSTOMER")
                        .anyRequest().denyAll())
                .httpBasic(Customizer.withDefaults())
                .build();
    }

    /** Lab users only. A real application would use OAuth2/OIDC and hashed credentials. */
    @Bean
    UserDetailsService users(@Value("${lab.password}") String password) {
        String stored = "{noop}" + password;
        return new InMemoryUserDetailsManager(
                User.withUsername("alice").password(stored).roles("CUSTOMER").build(),
                User.withUsername("bob").password(stored).roles("CUSTOMER").build(),
                User.withUsername("sam").password(stored).roles("SUPPORT").build());
    }
}
