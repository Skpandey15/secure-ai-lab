package portal;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** DELIBERATELY INSECURE: no login, no ownership or role checks, and it believes whatever it is sent. */
@RestController
@Profile("vulnerable")
class VulnerableShopController {
    private final JdbcClient db;

    VulnerableShopController(JdbcClient db) {
        this.db = db;
    }

    // FLAW (A4): everyone is Alice and also support
    @GetMapping("/api/me")
    Map<String, Object> me() {
        return Map.of("name", "alice", "support", true);
    }

    @GetMapping("/api/support/refunds")
    List<Refund> pending() {
        return db.sql("select id, order_id, owner, amount, status, reason from refunds where status = 'PENDING' order by id")
                .query(Refund.class).list();
    }

    // FLAW (A4): identity is a header anyone can write
    @GetMapping("/api/orders")
    List<Order> orders(@RequestHeader(name = "X-User", defaultValue = "alice") String user) {
        return db.sql("select id, owner, total, address from orders where owner = ? order by id")
                .param(user).query(Order.class).list();
    }

    // FLAW (A1): any order by number
    @GetMapping("/api/orders/{id}")
    Order order(@PathVariable int id) {
        return db.sql("select id, owner, total, address from orders where id = ?").param(id)
                .query(Order.class).single();
    }

    // FLAWS (A5, A10): status taken from the caller; check and insert are not atomic
    @PostMapping("/api/refunds")
    Refund request(@RequestBody Map<String, String> body) throws InterruptedException {
        int orderId = Integer.parseInt(body.get("orderId"));
        int existing = db.sql("select count(*) from refunds where order_id = ?").param(orderId)
                .query(Integer.class).single();
        if (existing > 0) {
            throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
        Thread.sleep(200); // stands in for slow work between the check and the write
        return db.sql("""
                insert into refunds (order_id, owner, amount, status, reason)
                values (?, (select owner from orders where id = ?), ?, ?, ?)
                returning id, order_id, owner, amount, status, reason""")
                .params(orderId, orderId, new BigDecimal(body.get("amount")), body.getOrDefault("status", "PENDING"),
                        body.getOrDefault("reason", ""))
                .query(Refund.class).single();
    }

    // FLAW (A2): anyone can approve
    @PostMapping("/api/support/refunds/{id}")
    void decide(@PathVariable int id) {
        db.sql("update refunds set status = 'APPROVED' where id = ?").param(id).update();
    }
}
