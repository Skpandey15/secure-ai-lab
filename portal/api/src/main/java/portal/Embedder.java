package portal;

/** Turns text into a point, so that texts about the same thing end up close together. */
interface Embedder {
    float[] embed(String text);
}
