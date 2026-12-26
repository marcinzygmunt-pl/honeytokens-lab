package demo.secure.detect;

import io.micronaut.context.annotation.Value;
import jakarta.inject.Singleton;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A series of failed logins from one caller: AppSensor AE3 "High Rate of Login Attempts".
 * It counts per IP address, not per account: before a successful login the account is only a guess,
 * so there is nothing else to count on.
 */
@Singleton
public class LoginBruteForceSensor {

    private final SecurityEvents events;
    private final Duration window;
    private final long failThreshold;
    private final Map<String, SlidingWindowCounter> callers;

    public LoginBruteForceSensor(SecurityEvents events,
                                 @Value("${detect.login.window:1m}") Duration window,
                                 @Value("${detect.login.fail-threshold:10}") long failThreshold,
                                 @Value("${detect.login.max-callers:10000}") int maxCallers) {
        this.events = events;
        this.window = window;
        this.failThreshold = failThreshold;
        // A limit on tracked callers: the sensor must not become a way to exhaust memory.
        this.callers = new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, SlidingWindowCounter> eldest) {
                return size() > maxCallers;
            }
        };
    }

    public void attempted(String caller, boolean success) {
        if (success) {
            return;
        }
        boolean alarm;
        synchronized (callers) {
            alarm = callers.computeIfAbsent(caller, key -> new SlidingWindowCounter(window, failThreshold)).hit();
        }
        if (alarm) {
            events.raise(new SecurityEvent(SecurityEvent.Type.LOGIN_BRUTE_FORCE, Instant.now(), false, Map.of(
                    "caller", caller,
                    "failThreshold", Long.toString(failThreshold),
                    "window", window.toString())));
        }
    }

    int trackedCallers() {
        synchronized (callers) {
            return callers.size();
        }
    }
}
