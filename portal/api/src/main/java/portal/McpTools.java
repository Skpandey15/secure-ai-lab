package portal;

import java.math.BigDecimal;

import jakarta.validation.Validator;
import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * What an outside agent may do (ASI02): look at one of its user's orders, and ask for a refund. No
 * tool approves, pays, lists other people or runs anything (ASI05). No argument says who the user is.
 */
@Component
@Profile("!vulnerable")
class McpTools {
    private final ShopController shop;
    private final Validator validator;
    private final AuditLog audit;
    private final RateLimiter limits;
    private final AgentStop agents;

    McpTools(ShopController shop, Validator validator, AuditLog audit, RateLimiter limits, AgentStop agents) {
        this.shop = shop;
        this.validator = validator;
        this.audit = audit;
        this.limits = limits;
        this.agents = agents;
    }

    @McpTool(name = "find_order", description = "Look up one of the current user's orders by its number")
    String findOrder(@McpToolParam(description = "Order number", required = true) int orderId) {
        var user = called("find_order " + orderId);
        try {
            Order order = shop.order(orderId, user);
            return "Order " + order.id() + ", total " + order.total();
        } catch (ResponseStatusException e) {
            audit.record(user.getName(), "MCP_REFUSED", "find_order " + orderId);
            return "No such order";
        }
    }

    @McpTool(name = "request_refund", description = "Ask for a refund on one of the current user's orders. A person must approve it")
    String requestRefund(@McpToolParam(description = "Order number", required = true) int orderId,
            @McpToolParam(description = "Amount to refund", required = true) BigDecimal amount) {
        var user = called("request_refund " + orderId + " " + amount);
        // ASI08: an agent stuck in a loop cannot file refunds without end
        limits.check("mcp-refund", user.getName(), 3);
        var request = new ShopController.RefundRequest(orderId, amount, "asked by an agent");
        if (!validator.validate(request).isEmpty()) {
            return "Refund not possible";
        }
        try {
            Refund refund = shop.request(request, user);
            return "Refund " + refund.id() + " requested, waiting for a person to approve it";
        } catch (ResponseStatusException e) {
            audit.record(user.getName(), "MCP_REFUSED", "request_refund " + orderId);
            return "Refund not possible";
        }
    }

    /** Every call is limited and written down, under the person's name. */
    private Authentication called(String what) {
        var user = SecurityContextHolder.getContext().getAuthentication();
        agents.check(user.getName()); // again here: the stop may have arrived after the request did
        limits.check("mcp", user.getName(), 20);
        audit.record(user.getName(), "MCP_TOOL", what);
        return user;
    }
}
