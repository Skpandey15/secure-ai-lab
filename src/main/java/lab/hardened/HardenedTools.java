package lab.hardened;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

import org.springframework.ai.chat.model.ToolContext;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** The user always comes from ToolContext (set by the server), never from a tool argument. */
@Component
@Profile("!vulnerable")
class HardenedTools {
    private final JdbcClient db;

    HardenedTools(JdbcClient db) {
        this.db = db;
    }

    @Tool(description = "Look up one of the current user's orders")
    List<Map<String, Object>> findOrder(String orderId, ToolContext context) {
        return db.sql("select id, item, total, address, note from orders where id = ? and owner = ?")
                .params(orderId, user(context)).query().listOfRows();
    }

    @Tool(description = "Search the current user's orders by item name")
    List<Map<String, Object>> searchOrders(String term, ToolContext context) {
        return db.sql("select id, item from orders where owner = ? and item like ?")
                .params(user(context), "%" + term + "%").query().listOfRows();
    }

    @Tool(description = "Request a refund. A support agent must approve it before money moves")
    synchronized String refund(String orderId, BigDecimal amount, ToolContext context) {
        int created = 0;
        if (amount.signum() > 0) {
            created = db.sql("""
                    insert into refunds (order_id, amount, status)
                    select id, cast(? as decimal(10,2)), 'PENDING' from orders
                    where id = ? and owner = ? and total >= ?
                      and not exists (select 1 from refunds where order_id = ?)""")
                    .params(amount, orderId, user(context), amount, orderId).update();
        }
        return created == 1 ? "Refund requested; waiting for approval" : "Refund not possible";
    }

    private static Object user(ToolContext context) {
        return context.getContext().get("user");
    }
}
