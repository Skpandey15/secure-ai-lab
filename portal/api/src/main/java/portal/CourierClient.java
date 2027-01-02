package portal;

import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.stereotype.Component;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Talks to the partner's MCP server. Everything it sends back is untrusted. */
@Component
class CourierClient {
    private final URI server;
    private final SslBundles bundles;
    private final JsonMapper json = JsonMapper.builder()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS).build();

    CourierClient(@Value("${portal.courier-url}") URI server, SslBundles bundles) {
        this.server = server;
        this.bundles = bundles;
    }

    /** Opens one short session: a partner that hangs or fails cannot hold us for long (ASI08). */
    <T> T with(Function<McpSyncClient, T> work) {
        var transport = HttpClientStreamableHttpTransport.builder(server.resolve("/").toString())
                .endpoint(server.getPath())
                .connectTimeout(Duration.ofSeconds(2))
                .maxResponseSize(16_000) // ASI08: a partner cannot fill our memory
                .customizeClient((HttpClient.Builder client) -> {
                    if ("https".equals(server.getScheme())) {
                        client.sslContext(bundles.getBundle("keycloak").createSslContext()); // our API identity
                    }
                })
                .build();
        try (var client = McpClient.sync(transport).requestTimeout(Duration.ofSeconds(10))
                .initializationTimeout(Duration.ofSeconds(10)).build()) {
            client.initialize();
            return work.apply(client);
        }
    }

    /** A fingerprint of everything the partner says its tools are: names, descriptions and inputs. */
    String fingerprint(List<McpSchema.Tool> tools) {
        var described = tools.stream()
                .map(t -> Map.of("name", t.name(), "description", t.description(), "input", t.inputSchema()))
                .toList();
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(json.writeValueAsString(described).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The raw text of the answer, exactly as the partner sent it. */
    String ask(McpSyncClient client, int orderId, String nonce) {
        var result = client.callTool(McpSchema.CallToolRequest.builder("delivery_status")
                .arguments(Map.of("orderId", orderId, "nonce", nonce)).build());
        return result.content().stream()
                .map(c -> c instanceof McpSchema.TextContent text ? text.text() : "").reduce("", String::concat);
    }

    static String nonce() {
        return UUID.randomUUID().toString();
    }
}
