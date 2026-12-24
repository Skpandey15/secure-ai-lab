package portal;

import java.io.IOException;
import java.util.List;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

/** Files are never written to disk under a name the caller chose: the text goes into the database. */
@RestController
@Profile("!vulnerable")
class DocumentController {
    private static final int PER_USER = 20;
    private static final int PER_MINUTE = 30;
    private final DocumentStore store;
    private final RateLimiter limits;
    private final RowSecurity rows;
    private final AuditLog audit;

    DocumentController(DocumentStore store, RowSecurity rows, AuditLog audit, RateLimiter limits) {
        this.limits = limits;
        this.store = store;
        this.rows = rows;
        this.audit = audit;
    }

    record Import(String url) {}

    @GetMapping("/api/documents")
    List<DocumentStore.Summary> list(Authentication user) {
        return rows.as(user, store::list);
    }

    @PostMapping("/api/documents")
    DocumentStore.Summary upload(@RequestParam MultipartFile file, @RequestParam(defaultValue = "false") boolean shared,
            Authentication user) throws IOException {
        limits.check("documents", user.getName(), PER_MINUTE);
        return save(UploadRules.name(file.getOriginalFilename()), UploadRules.text(file.getBytes()), shared, user);
    }

    @PostMapping("/api/documents/import")
    DocumentStore.Summary importFrom(@RequestBody Import request, Authentication user) {
        limits.check("documents", user.getName(), PER_MINUTE);
        return save("imported.txt", UploadRules.text(UploadRules.fetch(request.url())), false, user);
    }

    private DocumentStore.Summary save(String name, String text, boolean shared, Authentication user) {
        if (shared && !RowSecurity.isSupport(user)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        long mine = rows.as(user, store::list).stream().filter(d -> d.owner().equals(user.getName())).count();
        if (mine >= PER_USER) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
        }
        var pieces = store.split(text);
        return rows.as(user, () -> {
            var saved = store.save(user.getName(), shared, name, pieces);
            audit.record(user.getName(), "DOCUMENT_ADDED", "document " + saved.id() + (shared ? " shared" : " private"));
            return saved;
        });
    }
}
