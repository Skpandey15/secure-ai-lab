package portal;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.context.annotation.Profile;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Who you are comes from the server-side session, never from the request. */
@RestController
@Profile("!vulnerable")
class ShopController {
    private final JdbcClient db;
    private final TransactionTemplate tx;
    private final AuditLog audit;

    ShopController(JdbcClient db, TransactionTemplate tx, AuditLog audit) {
        this.db = db;
        this.tx = tx;
        this.audit = audit;
    }

    /** Only these fields can be sent; anything else in the JSON is ignored (A5). */
    record RefundRequest(@NotNull Integer orderId, @NotNull @DecimalMin("0.01") @Digits(integer = 8, fraction = 2) BigDecimal amount,
            @Size(max = 500) String reason) {}

    record Decision(@NotNull Boolean approve) {}

    @GetMapping("/api/me")
    Map<String, Object> me(Authentication user) {
        return Map.of("name", user.getName(), "support", isSupport(user));
    }

    @GetMapping("/api/orders")
    List<Order> orders(Authentication user) {
        // A1: filtered here, and again by row-level security
        return as(user, () -> db.sql("select id, owner, total, address from orders where owner = ? order by id")
                .param(user.getName()).query(Order.class).list());
    }

    @GetMapping("/api/orders/{id}")
    Order order(@PathVariable int id, Authentication user) {
        return as(user, () -> db.sql("select id, owner, total, address from orders where id = ? and owner = ?")
                .params(id, user.getName()).query(Order.class).optional())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    @PostMapping("/api/refunds")
    Refund request(@Valid @RequestBody RefundRequest body, Authentication user) {
        try {
            return as(user, () -> {
                Refund refund = db.sql("""
                        insert into refunds (order_id, owner, amount, reason)
                        select id, owner, ?, ? from orders where id = ? and owner = ? and total >= ?
                        returning id, order_id, owner, amount, status, reason""")
                        .params(body.amount(), body.reason() == null ? "" : body.reason(), body.orderId(), user.getName(), body.amount())
                        .query(Refund.class).optional()
                        .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Refund not possible"));
                audit.record(user.getName(), "REFUND_REQUESTED", "refund " + refund.id() + " order " + refund.orderId() + " amount " + refund.amount());
                return refund;
            });
        } catch (DuplicateKeyException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A refund already exists for this order");
        }
    }

    @GetMapping("/api/support/refunds")
    List<Refund> pending(Authentication user) {
        return as(user, () -> db.sql("select id, order_id, owner, amount, status, reason from refunds where status = 'PENDING' order by id")
                .query(Refund.class).list());
    }

    @PostMapping("/api/support/refunds/{id}")
    void decide(@PathVariable int id, @Valid @RequestBody Decision decision, Authentication user) {
        String status = decision.approve() ? "APPROVED" : "REJECTED";
        as(user, () -> {
            int changed = db.sql("update refunds set status = ?, decided_by = ? where id = ? and status = 'PENDING'")
                    .params(status, user.getName(), id).update();
            if (changed != 1) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
            audit.record(user.getName(), "REFUND_" + status, "refund " + id);
            return null;
        });
    }

    /** Runs the work in one transaction, telling the database who it is for (row-level security). */
    private <T> T as(Authentication user, Supplier<T> work) {
        return tx.execute(status -> {
            db.sql("select set_config('app.user', ?, true), set_config('app.role', ?, true)")
                    .params(user.getName(), isSupport(user) ? "SUPPORT" : "CUSTOMER").query().singleRow();
            return work.get();
        });
    }

    private static boolean isSupport(Authentication user) {
        return user.getAuthorities().stream().anyMatch(a -> "ROLE_SUPPORT".equals(a.getAuthority()));
    }
}
