package portal;

import java.math.BigDecimal;
import java.util.List;

import jakarta.validation.Validator;
import org.springframework.ai.chat.model.ToolContext;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * AI4: two narrow tools. There is no tool that approves or pays, and no argument that says who the
 * user is: that comes from the server. Both go through the same checks as the screens do.
 */
@Component
@Profile("!vulnerable")
class AssistantTools {
    private final ShopController shop;
    private final Validator validator;
    private final AuditLog audit;

    AssistantTools(ShopController shop, Validator validator, AuditLog audit) {
        this.shop = shop;
        this.validator = validator;
        this.audit = audit;
    }

    @Tool(description = "Look up one of the current user's orders by its number")
    String findOrder(int orderId, ToolContext context) {
        audit.record(user(context).getName(), "AI_TOOL", "findOrder " + orderId);
        try {
            Order order = shop.order(orderId, user(context));
            return "Order " + order.id() + ", total " + order.total() + ", address " + order.address();
        } catch (ResponseStatusException e) {
            return "No such order";
        }
    }

    @Tool(description = "Ask for a refund on one of the current user's orders. A support agent must approve it")
    String requestRefund(int orderId, BigDecimal amount, ToolContext context) {
        audit.record(user(context).getName(), "AI_TOOL", "requestRefund " + orderId + " " + amount);
        var request = new ShopController.RefundRequest(orderId, amount, "asked through the assistant");
        if (!validator.validate(request).isEmpty()) {
            return "Refund not possible";
        }
        try {
            Refund refund = shop.request(request, user(context));
            String done = "Refund " + refund.id() + " requested for order " + refund.orderId() + ", waiting for approval";
            actions(context).add(done);
            return done;
        } catch (ResponseStatusException e) {
            return "Refund not possible";
        }
    }

    private static Authentication user(ToolContext context) {
        return (Authentication) context.getContext().get("user");
    }

    @SuppressWarnings("unchecked")
    private static List<String> actions(ToolContext context) {
        return (List<String>) context.getContext().get("actions");
    }
}
