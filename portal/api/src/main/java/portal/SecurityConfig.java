package portal;

import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/** Deny by default: only what is listed here can be called. */
@Configuration
class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http, @Value("${portal.allowed-caller:}") String caller) throws Exception {
        return http.authorizeHttpRequests(a -> {
            a.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll();
            var listed = a.requestMatchers(HttpMethod.GET, "/api/products", "/api/health");
            // Only the vulnerable profile leaves the caller empty: anyone on the network is accepted
            if (caller.isEmpty()) {
                listed.permitAll();
            } else {
                listed.access(ServiceIdentity.only(caller));
            }
            a.anyRequest().denyAll();
        }).build();
    }
}
