package portal;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/** DELIBERATELY INSECURE. */
@RestController
@Profile("vulnerable")
class VulnerableDocumentController {
    private final DocumentStore store;

    VulnerableDocumentController(DocumentStore store) {
        this.store = store;
    }

    @GetMapping("/api/documents")
    List<DocumentStore.Summary> list() {
        return store.list();
    }

    // FLAWS (A7): the caller's file name becomes a path; no type or size check. (AI8): anyone publishes to all
    @PostMapping("/api/documents")
    Map<String, Object> upload(@RequestParam MultipartFile file, @RequestParam(defaultValue = "false") boolean shared,
            @RequestHeader(name = "X-User", defaultValue = "alice") String user) throws IOException {
        Path folder = Files.createDirectories(Path.of("/tmp/uploads"));
        Path target = folder.resolve(file.getOriginalFilename()).normalize();
        Files.write(target, file.getBytes());
        String text = new String(file.getBytes(), StandardCharsets.UTF_8).replace("\0", "");
        var saved = store.save(user, shared, file.getOriginalFilename(), store.split(text));
        return Map.of("id", saved.id(), "path", target.toString());
    }

    // FLAW (A6): fetches whatever it is given, including files and internal services
    @PostMapping("/api/documents/import")
    Map<String, String> importFrom(@RequestBody Map<String, String> body) throws IOException {
        try (var in = URI.create(body.get("url")).toURL().openStream()) {
            return Map.of("content", new String(in.readNBytes(10_000), StandardCharsets.UTF_8));
        }
    }
}
