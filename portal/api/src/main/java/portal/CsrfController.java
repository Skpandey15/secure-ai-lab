package portal;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class CsrfController {
    /** Reading the token makes Spring Security set the XSRF-TOKEN cookie. */
    @GetMapping("/api/csrf")
    void csrf(CsrfToken token) {
        if (token != null) {
            token.getToken();
        }
    }
}
