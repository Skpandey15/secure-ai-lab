package portal;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * A8: a fixed one-minute window for each signed-in user, for the expensive calls. The proxy limits
 * each address; this one still holds when one account is used from many addresses.
 */
@Component
@Profile("!vulnerable")
class RateLimiter {
    private final Map<String, long[]> windows = new ConcurrentHashMap<>();

    void check(String what, String user, int perMinute) {
        long minute = System.currentTimeMillis() / 60_000;
        long[] window = windows.compute(what + ":" + user, (key, old) ->
                old == null || old[0] != minute ? new long[] {minute, 1} : new long[] {minute, old[1] + 1});
        if (window[1] > perMinute) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
        }
    }
}
