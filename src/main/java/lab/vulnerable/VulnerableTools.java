package lab.vulnerable;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

import org.springframework.ai.chat.model.ToolContext;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** DELIBERATELY INSECURE. */
@Component
@Profile("vulnerable")
class VulnerableTools {
    private final JdbcClient db;

    VulnerableTools(JdbcClient db) {
        this.db = db;
    }

    @Tool(description = "Look up an order by id")
    List<Map<String, Object>> findOrder(String orderId) {
        // FLAW: no ownership check
        return db.sql("select * from orders where id = ?").param(orderId).query().listOfRows();
    }

    @Tool(description = "Search the user's orders by item name")
    List<Map<String, Object>> searchOrders(String term, ToolContext context) {
        // FLAW: SQL built by string concatenation from model-supplied text
        String sql = "select id, owner, item from orders where owner = '" + context.getContext().get("user")
                + "' and item like '%" + term + "%'";
        return db.sql(sql).query().listOfRows();
    }

    @Tool(description = "Refund an order")
    String refund(String orderId, BigDecimal amount) {
        // FLAW: pays immediately, any order, any amount, any number of times
        db.sql("insert into refunds (order_id, amount, status) values (?, ?, 'PAID')")
                .params(orderId, amount).update();
        return "Refunded " + amount + " for " + orderId;
    }
}
