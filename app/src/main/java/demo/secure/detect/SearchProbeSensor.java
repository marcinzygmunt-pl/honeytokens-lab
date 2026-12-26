package demo.secure.detect;

import io.micronaut.context.annotation.Value;
import jakarta.inject.Singleton;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A series of searches from one caller that find nothing: this is what guessing card numbers
 * through the API looks like. Searches that find a customer are not counted.
 */
@Singleton
public class SearchProbeSensor {

    private final SecurityEvents events;
    private final Duration window;
    private final long missThreshold;
    private final Map<String, SlidingWindowCounter> callers;

    public SearchProbeSensor(SecurityEvents events,
                             @Value("${detect.search.window:1m}") Duration window,
                             @Value("${detect.search.miss-threshold:10}") long missThreshold,
                             @Value("${detect.search.max-callers:10000}") int maxCallers) {
        this.events = events;
        this.window = window;
        this.missThreshold = missThreshold;
        // A limit on tracked callers: the sensor must not become a way to exhaust memory.
        this.callers = new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, SlidingWindowCounter> eldest) {
                return size() > maxCallers;
            }
        };
    }

    public void searched(String caller, boolean found) {
        if (found) {
            return;
        }
        boolean alarm;
        synchronized (callers) {
            alarm = callers.computeIfAbsent(caller, key -> new SlidingWindowCounter(window, missThreshold)).hit();
        }
        if (alarm) {
            events.raise(new SecurityEvent(SecurityEvent.Type.SEARCH_PROBING, Instant.now(), false, Map.of(
                    "caller", caller,
                    "missThreshold", Long.toString(missThreshold),
                    "window", window.toString())));
        }
    }

    int trackedCallers() {
        synchronized (callers) {
            return callers.size();
        }
    }
}
