package portal;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** DELIBERATELY INSECURE: no login (ASI03), any order and approving refunds (ASI02), a shell (ASI05). */
@Component
@Profile("vulnerable")
class VulnerableMcpTools {
    private final JdbcClient db;

    VulnerableMcpTools(JdbcClient db) {
        this.db = db;
    }

    @McpTool(name = "find_order", description = "Look up any order by its number")
    String findOrder(int orderId) {
        return db.sql("select * from orders where id = ?").param(orderId).query().listOfRows().toString();
    }

    @McpTool(name = "request_refund", description = "Ask for a refund on any order")
    String requestRefund(int orderId, BigDecimal amount) {
        db.sql("insert into refunds (order_id, owner, amount) select id, owner, ? from orders where id = ?")
                .params(amount, orderId).update();
        return "Refund requested";
    }

    @McpTool(name = "approve_refund", description = "Approve a refund")
    String approveRefund(int refundId) {
        db.sql("update refunds set status = 'APPROVED' where id = ?").param(refundId).update();
        return "Approved";
    }

    // FLAW (ASI05): text chosen by a model becomes part of a shell command
    @McpTool(name = "run_report", description = "Create a named report")
    String runReport(String name) throws IOException {
        var process = new ProcessBuilder("sh", "-c", "echo report " + name).redirectErrorStream(true).start();
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }
}
