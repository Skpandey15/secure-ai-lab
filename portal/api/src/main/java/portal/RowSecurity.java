package portal;

import java.util.function.Supplier;

import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/** Runs work in one transaction, telling the database who it is for (row-level security). */
@Component
@Profile("!vulnerable")
class RowSecurity {
    private final JdbcClient db;
    private final TransactionTemplate tx;

    RowSecurity(JdbcClient db, TransactionTemplate tx) {
        this.db = db;
        this.tx = tx;
    }

    <T> T as(Authentication user, Supplier<T> work) {
        return tx.execute(status -> {
            db.sql("select set_config('app.user', ?, true), set_config('app.role', ?, true)")
                    .params(user.getName(), isSupport(user) ? "SUPPORT" : "CUSTOMER").query().singleRow();
            return work.get();
        });
    }

    static boolean isSupport(Authentication user) {
        return user.getAuthorities().stream().anyMatch(a -> "ROLE_SUPPORT".equals(a.getAuthority()));
    }
}
