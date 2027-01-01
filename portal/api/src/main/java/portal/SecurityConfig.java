package portal;

import java.util.List;

import jakarta.servlet.DispatcherType;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/** DELIBERATELY INSECURE: no login, no CSRF protection, any website may read the answers. */
@Configuration
@Profile("vulnerable")
class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        var cors = new CorsConfiguration().applyPermitDefaultValues();
        cors.setAllowedOrigins(null);
        cors.setAllowedOriginPatterns(List.of("*")); // FLAW (B9)
        cors.setAllowCredentials(true);
        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cors);
        return http.cors(c -> c.configurationSource(source))
                .csrf(c -> c.disable()) // FLAW (B3)
                .headers(h -> h.frameOptions(f -> f.disable())) // FLAW (B5)
                .authorizeHttpRequests(a -> a
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers("/api/products", "/api/health", "/api/orders", "/api/orders/*",
                                "/api/refunds", "/api/me", "/api/support/refunds", "/api/support/refunds/*",
                                "/api/chat", "/api/chat/history",
                                "/api/documents", "/api/documents/import",
                                "/mcp", "/api/support/agent/review").permitAll() // FLAW (ASI03): MCP without a login
                        .anyRequest().denyAll())
                .build();
    }
}
