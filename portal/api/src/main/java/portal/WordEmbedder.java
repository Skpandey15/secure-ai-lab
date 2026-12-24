package portal;

import java.util.Locale;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/** Repeatable stand-in for tests: texts that share words are close. It understands nothing. */
@Component
@ConditionalOnProperty(name = "portal.model", havingValue = "scripted")
class WordEmbedder implements Embedder {
    @Override
    public float[] embed(String text) {
        float[] point = new float[768];
        point[0] = 0.01f; // never all zeros
        for (String word : text.toLowerCase(Locale.ROOT).split("\\W+")) {
            if (!word.isEmpty()) {
                point[Math.floorMod(word.hashCode(), point.length)] += 1;
            }
        }
        return point;
    }
}
