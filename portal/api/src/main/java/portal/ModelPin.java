package portal;

import java.util.List;
import java.util.Set;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * AI9: a model name is a label that can be pointed at other weights. The API refuses to start unless
 * what is installed under each name has a digest someone approved.
 */
@Component
@Profile("!vulnerable")
@ConditionalOnProperty(name = "portal.model", havingValue = "ollama")
class ModelPin {
    record Tags(List<Model> models) {}

    record Model(String name, String digest) {}

    ModelPin(@Value("${spring.ai.ollama.base-url}") String ollama,
            @Value("${spring.ai.ollama.chat.model}") String chat,
            @Value("${portal.chat-model-digests}") Set<String> chatDigests,
            @Value("${spring.ai.ollama.embedding.model}") String embedding,
            @Value("${portal.embedding-model-digests}") Set<String> embeddingDigests) {
        var installed = RestClient.create(ollama).get().uri("/api/tags").retrieve().body(Tags.class).models();
        check(installed, chat, chatDigests);
        check(installed, embedding, embeddingDigests);
    }

    /** Every model listed under the name must be approved: we cannot tell which one would answer. */
    private static void check(List<Model> installed, String wanted, Set<String> approved) {
        String name = wanted.contains(":") ? wanted : wanted + ":latest";
        var found = installed.stream().filter(m -> m.name().equals(name)).map(Model::digest).toList();
        if (found.isEmpty() || !approved.containsAll(found)) {
            throw new IllegalStateException("Model " + name + " does not match the pinned digest: " + found);
        }
    }
}
