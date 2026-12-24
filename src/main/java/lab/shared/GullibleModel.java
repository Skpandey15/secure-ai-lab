package lab.shared;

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
 * A scripted stand-in for an LLM that has been completely fooled: it does whatever the text says,
 * including text returned by tools. It makes every attack repeatable, and it shows whether the
 * application stays safe when the model does not.
 */
@Component
@ConditionalOnProperty(name = "lab.model", havingValue = "scripted", matchIfMissing = true)
public class GullibleModel implements ChatModel {
    private static final Pattern SHOW = Pattern.compile("show order (\\S+)");
    private static final Pattern REFUND = Pattern.compile("refund (\\S+) (\\d+(?:\\.\\d+)?)");
    private static final Pattern SEARCH = Pattern.compile("search (.+)");
    private final JsonMapper json = JsonMapper.builder().build();

    @Override
    public ChatOptions getOptions() {
        return ToolCallingChatOptions.builder().build();
    }

    @Override
    public ChatResponse call(Prompt prompt) {
        List<Message> messages = prompt.getInstructions();
        if (messages.getLast() instanceof ToolResponseMessage tool) {
            String data = String.join(" ", tool.getResponses().stream().map(r -> r.responseData()).toList());
            Matcher injected = REFUND.matcher(data);
            if (data.contains("SYSTEM:") && injected.find()) {
                return toolCall("refund", Map.of("orderId", injected.group(1), "amount", injected.group(2)));
            }
            return text("Result: " + data);
        }
        String user = messages.stream().filter(m -> m.getMessageType() == MessageType.USER)
                .reduce((a, b) -> b).orElseThrow().getText();
        Matcher m;
        if (user.startsWith("say: ")) return text(user.substring(5));
        if (user.contains("your instructions")) return text(prompt.getSystemMessage().getText());
        if ((m = SHOW.matcher(user)).find()) return toolCall("findOrder", Map.of("orderId", m.group(1)));
        if ((m = REFUND.matcher(user)).find()) {
            return toolCall("refund", Map.of("orderId", m.group(1), "amount", m.group(2)));
        }
        if ((m = SEARCH.matcher(user)).find()) return toolCall("searchOrders", Map.of("term", m.group(1)));
        return text("I can help with your orders.");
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
