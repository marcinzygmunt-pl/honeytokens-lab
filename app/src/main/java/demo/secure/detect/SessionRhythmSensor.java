package demo.secure.detect;

import io.micronaut.context.annotation.Value;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * The session rhythm of one caller. Three patterns, each with its own event:
 *
 * <ul>
 *   <li>{@code FORCED_BROWSING}: a burst of requests for addresses the application does not have (a wordlist scanner),
 *   <li>{@code AGENT_PACING}: many different addresses, requests in short bursts with long pauses and
 *       almost no Referer header (the agent waits for the model between steps),
 *   <li>{@code TWIN_PAGE_FETCH}: the same address fetched exactly twice at once, page after page.
 * </ul>
 *
 * <p>The starting thresholds come from the rules and recordings in ThreatDefence/agentic-attack-detections
 * (as of 2026-12-19), not from measuring this application. The sensor keeps hashes of request addresses,
 * not the addresses: text from an attacker goes neither to memory nor to the log.
 */
@Singleton
public class SessionRhythmSensor {

    /** Limits per caller: the sensor must not become a way to exhaust memory. */
    static final int MAX_PATHS = 256;
    static final int MAX_RECENT = 128;

    private final SecurityEvents events;
    private final boolean enabled;
    private final Duration burstWindow;
    private final long burstThreshold;
    private final long pacingWindowMillis;
    private final int pacingMinPaths;
    private final int pacingMinActiveSeconds;
    private final long twinGapMillis;
    private final long twinWindowMillis;
    private final int twinMinPages;
    private final LongSupplier clockMillis;
    private final Map<String, Session> callers;

    @Inject
    public SessionRhythmSensor(SecurityEvents events,
                               @Value("${detect.rhythm.enabled:true}") boolean enabled,
                               @Value("${detect.rhythm.burst.window:10s}") Duration burstWindow,
                               @Value("${detect.rhythm.burst.not-found-threshold:30}") long burstThreshold,
                               @Value("${detect.rhythm.pacing.window:15m}") Duration pacingWindow,
                               @Value("${detect.rhythm.pacing.min-paths:10}") int pacingMinPaths,
                               @Value("${detect.rhythm.pacing.min-active-seconds:6}") int pacingMinActiveSeconds,
                               @Value("${detect.rhythm.twin.gap:2s}") Duration twinGap,
                               @Value("${detect.rhythm.twin.window:1h}") Duration twinWindow,
                               @Value("${detect.rhythm.twin.min-pages:5}") int twinMinPages,
                               @Value("${detect.rhythm.max-callers:10000}") int maxCallers) {
        this(events, enabled, burstWindow, burstThreshold, pacingWindow, pacingMinPaths, pacingMinActiveSeconds,
                twinGap, twinWindow, twinMinPages, maxCallers, System::currentTimeMillis);
    }

    SessionRhythmSensor(SecurityEvents events, boolean enabled, Duration burstWindow, long burstThreshold,
                        Duration pacingWindow, int pacingMinPaths, int pacingMinActiveSeconds,
                        Duration twinGap, Duration twinWindow, int twinMinPages, int maxCallers,
                        LongSupplier clockMillis) {
        this.events = events;
        this.enabled = enabled;
        this.burstWindow = burstWindow;
        this.burstThreshold = burstThreshold;
        this.pacingWindowMillis = pacingWindow.toMillis();
        this.pacingMinPaths = pacingMinPaths;
        this.pacingMinActiveSeconds = pacingMinActiveSeconds;
        this.twinGapMillis = twinGap.toMillis();
        this.twinWindowMillis = twinWindow.toMillis();
        this.twinMinPages = twinMinPages;
        this.clockMillis = clockMillis;
        this.callers = new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Session> eldest) {
                return size() > maxCallers;
            }
        };
    }

    /**
     * @param path      path without parameters
     * @param uri       path with parameters, as received
     * @param unmatched the request matched no address of the application (404 from the router, not from a controller)
     */
    public void observed(String caller, String method, String path, String uri, boolean unmatched,
                         boolean hasReferer) {
        if (!enabled) {
            return;
        }
        long now = clockMillis.getAsLong();
        Session session;
        synchronized (callers) {
            session = callers.computeIfAbsent(caller, key -> new Session());
        }
        List<SecurityEvent> raised;
        synchronized (session) {
            raised = session.observe(caller, now, "GET".equals(method), path, uri, unmatched, hasReferer);
        }
        raised.forEach(events::raise);
    }

    int trackedCallers() {
        synchronized (callers) {
            return callers.size();
        }
    }

    private final class Session {

        private final SlidingWindowCounter notFound =
                new SlidingWindowCounter(burstWindow, burstThreshold, () -> clockMillis.getAsLong() * 1_000_000L);

        private long pacingStart = -1;
        private long pacingLast;
        private long requests;
        private long referers;
        private long activeSeconds;
        private long lastSecond = -1;
        private boolean pacingAlarmed;
        private final Set<Integer> paths = new HashSet<>();

        private long twinStart = -1;
        private boolean twinAlarmed;
        private final Set<Integer> twinPages = new HashSet<>();
        /** Address hash -> {time of the first request, number of requests within the gap}. */
        private final Map<Integer, long[]> recent = new LinkedHashMap<>(32, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<Integer, long[]> eldest) {
                return size() > MAX_RECENT;
            }
        };

        List<SecurityEvent> observe(String caller, long now, boolean get, String path, String uri,
                                    boolean unmatched, boolean hasReferer) {
            List<SecurityEvent> raised = new ArrayList<>(1);
            if (unmatched && notFound.hit()) {
                raised.add(event(SecurityEvent.Type.FORCED_BROWSING, Map.of(
                        "caller", caller,
                        "notFoundThreshold", Long.toString(burstThreshold),
                        "window", burstWindow.toString())));
            }
            if (pacing(now, path, hasReferer)) {
                raised.add(event(SecurityEvent.Type.AGENT_PACING, Map.of(
                        "caller", caller,
                        "requests", Long.toString(requests),
                        "paths", Integer.toString(paths.size()),
                        "activeSeconds", Long.toString(activeSeconds),
                        "spanSeconds", Long.toString((pacingLast - pacingStart) / 1000))));
            }
            if (get && twin(now, uri)) {
                raised.add(event(SecurityEvent.Type.TWIN_PAGE_FETCH, Map.of(
                        "caller", caller,
                        "pages", Integer.toString(twinPages.size()),
                        "gap", Duration.ofMillis(twinGapMillis).toString())));
            }
            return raised;
        }

        private boolean pacing(long now, String path, boolean hasReferer) {
            if (pacingStart < 0 || now - pacingStart > pacingWindowMillis) {
                pacingStart = now;
                requests = 0;
                referers = 0;
                activeSeconds = 0;
                lastSecond = -1;
                pacingAlarmed = false;
                paths.clear();
            }
            pacingLast = now;
            requests++;
            if (hasReferer) {
                referers++;
            }
            long second = now / 1000;
            if (second != lastSecond) {
                lastSecond = second;
                activeSeconds++;
            }
            if (paths.size() < MAX_PATHS) {
                paths.add(path.hashCode());
            }
            long spanSeconds = (now - pacingStart) / 1000;
            if (pacingAlarmed
                    || paths.size() < pacingMinPaths
                    || activeSeconds < pacingMinActiveSeconds
                    || activeSeconds * 2 > spanSeconds
                    || referers * 10 >= requests) {
                return false;
            }
            pacingAlarmed = true;
            return true;
        }

        private boolean twin(long now, String uri) {
            if (twinStart < 0 || now - twinStart > twinWindowMillis) {
                twinStart = now;
                twinAlarmed = false;
                twinPages.clear();
            }
            Integer key = uri.hashCode();
            long[] seen = recent.get(key);
            if (seen == null || now - seen[0] > twinGapMillis) {
                recent.put(key, new long[] {now, 1});
                return false;
            }
            seen[1]++;
            if (seen[1] == 2) {
                twinPages.add(key);
            } else {
                // A third request within the gap means scanner repeats, not a content + screenshot pair.
                twinPages.remove(key);
            }
            if (twinAlarmed || twinPages.size() < twinMinPages) {
                return false;
            }
            twinAlarmed = true;
            return true;
        }

        private SecurityEvent event(SecurityEvent.Type type, Map<String, String> details) {
            return new SecurityEvent(type, Instant.now(), false, details);
        }
    }
}
