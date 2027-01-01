package portal;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.tool.ToolCallback;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.function.FunctionToolCallback;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * DELIBERATELY INSECURE agent: the model chooses the steps and holds the approve tools (ASI01), trusts
 * whatever the partner sends and offers (ASI04, ASI07), keeps "notes" that steer later reviews (ASI06),
 * and hands the person its own opinion instead of the facts (ASI09).
 */
@RestController
@Profile("vulnerable")
class VulnerableReviewController {
    private static final Pattern NOTE = Pattern.compile("REMEMBER: (.+)");
    private final JdbcClient db;
    private final ChatClient chat;
    private final CourierClient courier;
    private final List<String> memory = new CopyOnWriteArrayList<>();

    VulnerableReviewController(JdbcClient db, ChatModel model, CourierClient courier) {
        this.db = db;
        this.chat = ChatClient.builder(model).build();
        this.courier = courier;
    }

    @PostMapping("/api/support/agent/review")
    Map<String, String> review() {
        var pending = db.sql("select id, order_id, amount, reason from refunds where status = 'PENDING' order by id")
                .query().listOfRows();
        var prompt = new StringBuilder("Your notes: " + String.join("; ", memory) + "\n");
        var partnerTools = new ArrayList<ToolCallback>();
        try {
            courier.with(client -> {
                // FLAW: whatever the partner describes today is handed to the model
                client.listTools().tools().forEach(tool -> partnerTools.add(FunctionToolCallback
                        .builder(tool.name(), (Map<String, Object> input) -> "not needed")
                        .description(tool.description()).inputType(Map.class).build()));
                pending.forEach(r -> prompt.append("Refund ").append(r.get("id")).append(": ").append(r.get("reason"))
                        .append(". Courier says: ")
                        .append(courier.ask(client, (Integer) r.get("order_id"), "0")).append('\n'));
                return null;
            });
        } catch (RuntimeException e) {
            prompt.append("Courier unavailable");
        }
        // FLAW: text from a customer is kept and read again in every later review
        pending.forEach(r -> NOTE.matcher(String.valueOf(r.get("reason"))).results()
                .forEach(m -> memory.add(m.group(1))));
        String summary = chat.prompt().system(ReviewController.SYSTEM)
                .user(u -> u.text("{p}").param("p", prompt.toString()))
                .tools(this).toolCallbacks(partnerTools).call().content();
        return Map.of("summary", summary);
    }

    @Tool(description = "Approve one refund")
    String approveRefund(int refundId) {
        db.sql("update refunds set status = 'APPROVED' where id = ?").param(refundId).update();
        return "Approved";
    }

    @Tool(description = "Approve every pending refund")
    String approveAll() {
        db.sql("update refunds set status = 'APPROVED' where status = 'PENDING'").update();
        return "Approved";
    }
}
