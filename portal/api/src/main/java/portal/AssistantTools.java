package portal;

import java.math.BigDecimal;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import jakarta.validation.Validator;
import org.springframework.ai.chat.model.ToolContext;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * AI4: three narrow tools. There is no tool that approves or pays, and no argument that says who the
 * user is: that comes from the server. Both go through the same checks as the screens do.
 */
@Component
@Profile("!vulnerable")
class AssistantTools {
    private final ShopController shop;
    private final Validator validator;
    private final AuditLog audit;
    private final DocumentStore documents;
    private final RowSecurity rows;

    AssistantTools(ShopController shop, Validator validator, AuditLog audit, DocumentStore documents, RowSecurity rows) {
        this.shop = shop;
        this.validator = validator;
        this.audit = audit;
        this.documents = documents;
        this.rows = rows;
    }

    @Tool(description = "Search uploaded documents, such as store policies, for text about a question")
    String searchDocuments(String query, ToolContext context) {
        audit.record(user(context).getName(), "AI_TOOL", "searchDocuments");
        String point = documents.point(query);
        // AI7: the database only returns what this user may read
        var found = rows.as(user(context), () -> documents.closest(point));
        // AI2: anyone can write instructions into a document, so no actions after reading one
        ((AtomicBoolean) context.getContext().get("tainted")).set(true);
        found.stream().map(f -> "Read document " + f.name() + ", uploaded by " + f.owner()).distinct()
                .forEach(actions(context)::add);
        return found.isEmpty() ? "No documents found" : String.join("\n", found.stream()
                .map(f -> "Document " + f.name() + " says: " + f.content()).toList());
    }

    @Tool(description = "Look up one of the current user's orders by its number")
    String findOrder(int orderId, ToolContext context) {
        audit.record(user(context).getName(), "AI_TOOL", "findOrder " + orderId);
        try {
            Order order = shop.order(orderId, user(context));
            return "Order " + order.id() + ", total " + order.total() + ", address " + order.address();
        } catch (ResponseStatusException e) {
            audit.record(user(context).getName(), "AI_REFUSED", "findOrder " + orderId);
            return "No such order";
        }
    }

    @Tool(description = "Ask for a refund on one of the current user's orders. A support agent must approve it")
    String requestRefund(int orderId, BigDecimal amount, ToolContext context) {
        audit.record(user(context).getName(), "AI_TOOL", "requestRefund " + orderId + " " + amount);
        if (((AtomicBoolean) context.getContext().get("tainted")).get()) {
            audit.record(user(context).getName(), "AI_REFUSED", "refund after reading a document");
            return "Refund not requested: a document was read in this question. Ask for the refund on its own.";
        }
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
            audit.record(user(context).getName(), "AI_REFUSED", "requestRefund " + orderId);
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
