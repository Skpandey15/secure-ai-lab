package portal;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Set;
import java.util.regex.Pattern;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** A6 and A7: what may come in, and where the server may fetch from. */
final class UploadRules {
    static final int MAX_BYTES = 100 * 1024;
    private static final Pattern NAME = Pattern.compile("(?!.*\\.\\.)[A-Za-z0-9 ._-]{1,80}\\.(txt|md)");
    private static final Set<String> IMPORT_HOSTS = Set.of("docs.example.com");

    private UploadRules() {}

    static String name(String name) {
        if (name == null || !NAME.matcher(name).matches()) {
            throw refused("Only .txt and .md files with a plain name");
        }
        return name;
    }

    /** The extension is only a claim: the content must really be text. */
    static String text(byte[] bytes) {
        if (bytes.length == 0 || bytes.length > MAX_BYTES) {
            throw refused("The file must be between 1 byte and 100 KB");
        }
        try {
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            if (text.chars().anyMatch(c -> Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t')) {
                throw refused("Not a text file");
            }
            return text;
        } catch (CharacterCodingException e) {
            throw refused("Not a text file");
        }
    }

    /** HTTPS, a listed host, a public address and no redirects. */
    static byte[] fetch(String address) {
        try {
            URI uri = URI.create(address);
            if (!"https".equals(uri.getScheme()) || uri.getHost() == null || !IMPORT_HOSTS.contains(uri.getHost())
                    || uri.getRawUserInfo() != null || uri.getPort() != -1) {
                throw refused("Importing from that address is not allowed");
            }
            for (InetAddress ip : InetAddress.getAllByName(uri.getHost())) {
                if (ip.isAnyLocalAddress() || ip.isLoopbackAddress() || ip.isLinkLocalAddress() || ip.isSiteLocalAddress()) {
                    throw refused("Importing from that address is not allowed");
                }
            }
            var client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.ofSeconds(5)).build();
            var response = client.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10)).build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            try (var body = response.body()) {
                if (response.statusCode() != 200) {
                    throw refused("Could not fetch it");
                }
                return body.readNBytes(MAX_BYTES + 1);
            }
        } catch (IOException | IllegalArgumentException e) {
            throw refused("Could not fetch it");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw refused("Could not fetch it");
        }
    }

    private static ResponseStatusException refused(String why) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, why);
    }
}
