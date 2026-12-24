package lab.hardened;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/** Fixed one-minute window per user, kept in memory. Use a shared store when you run several instances. */
@Component
@Profile("!vulnerable")
public class RateLimiter {
    private static final int LIMIT = 10;

    private record Window(long minute, int count) {}

    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    public boolean allow(String user) {
        long minute = System.currentTimeMillis() / 60_000;
        Window window = windows.merge(user, new Window(minute, 1),
                (old, fresh) -> old.minute() == minute ? new Window(minute, old.count() + 1) : fresh);
        return window.count() <= LIMIT;
    }

    public void reset() {
        windows.clear();
    }
}
