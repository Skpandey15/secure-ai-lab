package portal;

import java.util.regex.Pattern;

/** AI5 and B7: model output is untrusted. Links and image addresses are how data gets sent away. */
final class ReplyFilter {
    private static final Pattern LINK = Pattern.compile(
            "!?\\[[^\\]]*]\\s*[(\\[][^)\\]]*[)\\]]|(?i)\\b(?:https?|ftp|data|javascript):\\S+|//\\S+|www\\.\\S+");

    private ReplyFilter() {}

    static String clean(String text) {
        return text == null ? "" : LINK.matcher(text).replaceAll("(link removed)");
    }
}
