package portal;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * ASI10: the person can stop the agents that act for them, at once, without waiting for a token to
 * expire. Only a signed-in browser can call this: an agent's token is not accepted here.
 */
@RestController
@Profile("!vulnerable")
class AgentStop {
    private final Set<String> stopped = ConcurrentHashMap.newKeySet();
    private final AuditLog audit;

    AgentStop(AuditLog audit) {
        this.audit = audit;
    }

    @PostMapping("/api/agent/stop")
    void stop(Authentication user) {
        stopped.add(user.getName()); // stopping must work even if the audit log does not
        audit.record(user.getName(), "AGENT_STOPPED", "by the user");
    }

    @PostMapping("/api/agent/allow")
    void allow(Authentication user) {
        audit.record(user.getName(), "AGENT_ALLOWED", "by the user"); // no record, no restart
        stopped.remove(user.getName());
    }

    void check(String user) {
        if (isStopped(user)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Agents are stopped for this user");
        }
    }

    boolean isStopped(String user) {
        return stopped.contains(user);
    }
}
