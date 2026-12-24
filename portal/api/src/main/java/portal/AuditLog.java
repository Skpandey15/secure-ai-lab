package portal;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** Append-only trail. Never put passwords, tokens or full personal data in the detail. */
@Component
class AuditLog {
    private final JdbcClient db;

    AuditLog(JdbcClient db) {
        this.db = db;
    }

    void record(String actor, String action, String detail) {
        db.sql("insert into audit_log (actor, action, detail) values (?, ?, ?)")
                .params(clean(actor), action, clean(detail)).update();
    }

    /** Stops user-controlled text from forging extra lines when the log is exported. */
    private static String clean(String text) {
        String flat = text.replaceAll("\\p{Cntrl}", " ");
        return flat.length() > 200 ? flat.substring(0, 200) : flat;
    }
}
