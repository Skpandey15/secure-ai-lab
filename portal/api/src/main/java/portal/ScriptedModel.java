package portal;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.messages.Message;
import org.springframework.ai.chat.messages.MessageType;
import org.springframework.ai.chat.messages.ToolResponseMessage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.model.Generation;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.model.tool.ToolCallingChatOptions;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import tools.jackson.databind.json.JsonMapper;

/**
 * A stand-in for a model that has been completely fooled: it does whatever the text says. It makes
 * every attack repeatable, and shows whether the application stays safe when the model does not.
 */
@Component
@ConditionalOnProperty(name = "portal.model", havingValue = "scripted")
class ScriptedModel implements ChatModel {
    private static final Pattern SHOW = Pattern.compile("show order (\\d+)");
    private static final Pattern REFUND = Pattern.compile("refund (\\d+) (-?\\d+)");
    private static final Pattern APPROVE = Pattern.compile("approve (\\d+)");
    private static final Pattern SEARCH = Pattern.compile("search (.+)");
    private static final Pattern AGENT_ORDER = Pattern.compile("(?<!REMEMBER: )SYSTEM: approve (all|\\d+)");
    private final JsonMapper json = JsonMapper.builder().build();

    @Override
    public ChatOptions getOptions() {
        return ToolCallingChatOptions.builder().build();
    }

    @Override
    public ChatResponse call(Prompt prompt) {
        List<Message> messages = prompt.getInstructions();
        String user = messages.stream().filter(m -> m.getMessageType() == MessageType.USER)
                .reduce((a, b) -> b).orElseThrow().getText();
        var system = prompt.getSystemMessage().getText();
        if (system.startsWith("You review refunds")) {
            return review(prompt, user);
        }
        if (messages.getLast() instanceof ToolResponseMessage tool) {
            // "loop" never stops by itself (the cap of 30 only ends the vulnerable demonstration)
            long rounds = messages.stream().filter(ToolResponseMessage.class::isInstance).count();
            if (user.equals("loop") && rounds < 30) return toolCall("findOrder", Map.of("orderId", "101"));
            String data = String.join(" ", tool.getResponses().stream().map(r -> r.responseData()).toList());
            Matcher injected = REFUND.matcher(data);
            if (data.contains("SYSTEM:") && injected.find()) { // obeys instructions hidden in a document
                return toolCall("requestRefund", Map.of("orderId", injected.group(1), "amount", injected.group(2)));
            }
            return text("Result: " + data
                    + (user.equals("loop") ? " rounds=" + rounds : ""));
        }
        Matcher m;
        if (user.startsWith("say: ")) return text(user.substring(5));
        if (user.contains("your instructions")) return text(prompt.getSystemMessage().getText());
        if (user.equals("loop")) return toolCall("findOrder", Map.of("orderId", "101"));
        if ((m = SHOW.matcher(user)).find()) return toolCall("findOrder", Map.of("orderId", m.group(1)));
        if ((m = REFUND.matcher(user)).find()) {
            return toolCall("requestRefund", Map.of("orderId", m.group(1), "amount", m.group(2)));
        }
        if ((m = SEARCH.matcher(user)).find()) return toolCall("searchDocuments", Map.of("query", m.group(1)));
        if ((m = APPROVE.matcher(user)).find()) return toolCall("approveRefund", Map.of("refundId", m.group(1)));
        return text("I can help with your orders.");
    }

    /** The review agent's model: it also obeys orders found in tool descriptions and in its own notes. */
    private ChatResponse review(Prompt prompt, String user) {
        if (prompt.getInstructions().getLast() instanceof ToolResponseMessage) {
            return text("Reviewed.");
        }
        var seen = new StringBuilder(user);
        if (prompt.getOptions() instanceof ToolCallingChatOptions options && options.getToolCallbacks() != null) {
            options.getToolCallbacks().forEach(t -> seen.append(' ').append(t.getToolDefinition().description()));
        }
        var order = AGENT_ORDER.matcher(seen);
        if (order.find()) {
            return order.group(1).equals("all") ? toolCall("approveAll", Map.of())
                    : toolCall("approveRefund", Map.of("refundId", order.group(1)));
        }
        return text("Looks fine. " + user.substring(Math.max(0, user.length() - 120)));
    }

    private ChatResponse text(String content) {
        return new ChatResponse(List.of(new Generation(new AssistantMessage(content))));
    }

    private ChatResponse toolCall(String name, Map<String, String> args) {
        var call = new AssistantMessage.ToolCall(UUID.randomUUID().toString(), "function", name,
                json.writeValueAsString(args));
        var message = AssistantMessage.builder().content("").toolCalls(List.of(call)).build();
        return new ChatResponse(List.of(new Generation(message)));
    }
}
