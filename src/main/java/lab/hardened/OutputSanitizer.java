package lab.hardened;

import java.util.regex.Pattern;

import org.springframework.web.util.HtmlUtils;

/** Model output is untrusted: drop markdown links and images (a data-leak channel), then escape HTML. */
final class OutputSanitizer {
    private static final Pattern MARKDOWN_LINK = Pattern.compile("!?\\[[^\\]]*]\\([^)]*\\)");

    private OutputSanitizer() {}

    static String clean(String text) {
        return HtmlUtils.htmlEscape(MARKDOWN_LINK.matcher(text).replaceAll("(link removed)"));
    }
}
