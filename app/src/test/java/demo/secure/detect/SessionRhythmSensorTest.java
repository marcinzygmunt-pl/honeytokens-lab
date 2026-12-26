package demo.secure.detect;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** No database, no HTTP: the three rhythm patterns on a controlled clock. */
class SessionRhythmSensorTest {

    private static final String CALLER = "10.0.0.1";

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();
    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final SessionRhythmSensor sensor = sensor(true, 3);

    private SessionRhythmSensor sensor(boolean enabled, int maxCallers) {
        return new SessionRhythmSensor(new SecurityEvents(new SimpleMeterRegistry()), enabled,
                Duration.ofSeconds(10), 30, Duration.ofMinutes(15), 10, 6,
                Duration.ofSeconds(2), Duration.ofHours(1), 5, maxCallers, now::get);
    }

    @BeforeEach
    void listen() {
        log.start();
        ((Logger) LoggerFactory.getLogger(SecurityEvents.LOGGER_NAME)).addAppender(log);
    }

    @AfterEach
    void release() {
        ((Logger) LoggerFactory.getLogger(SecurityEvents.LOGGER_NAME)).detachAppender(log);
    }

    @Test
    void burstOfUnknownAddressesIsForcedBrowsingOncePerWindow() {
        for (int i = 0; i < 200; i++) {
            now.addAndGet(5);
            sensor.observed(CALLER, "GET", "/guess-" + i, "/guess-" + i, true, false);
        }

        List<String> events = lines("FORCED_BROWSING");
        assertEquals(1, events.size(), lines().toString());
        assertTrue(events.get(0).contains("\"caller\":\"10.0.0.1\""), events.get(0));
        // The burst lasts a second, so it is not the rhythm of an agent.
        assertEquals(List.of(), lines("AGENT_PACING"));
    }

    @Test
    void unknownAddressesBelowTheThresholdAndKnownOnesRaiseNothing() {
        for (int i = 0; i < 30; i++) {
            sensor.observed(CALLER, "GET", "/guess-" + i, "/guess-" + i, true, false);
        }
        for (int i = 0; i < 200; i++) {
            sensor.observed("10.0.0.2", "POST", "/customers/search", "/customers/search", false, false);
        }

        assertEquals(List.of(), lines());
    }

    @Test
    void manyAddressesInShortBurstsWithLongPausesIsAgentPacing() {
        // Six bursts of two requests with 20 s of "thinking" in between.
        for (int burst = 0; burst < 6; burst++) {
            now.addAndGet(20_000);
            sensor.observed(CALLER, "GET", "/a" + burst, "/a" + burst, false, false);
            now.addAndGet(100);
            sensor.observed(CALLER, "POST", "/b" + burst, "/b" + burst, false, false);
        }

        List<String> events = lines("AGENT_PACING");
        assertEquals(1, events.size(), lines().toString());
        assertTrue(events.get(0).contains("\"activeSeconds\":\"6\""), events.get(0));
        assertTrue(events.get(0).contains("\"paths\":\"1"), events.get(0));
        assertTrue(events.get(0).contains("\"spanSeconds\":\"100\""), events.get(0));
    }

    @Test
    void steadyClientOnFewAddressesIsNotAgentPacing() {
        // An API client: three addresses, one request every 20 s for 10 minutes.
        for (int i = 0; i < 30; i++) {
            now.addAndGet(20_000);
            sensor.observed(CALLER, "POST", "/p" + (i % 3), "/p" + (i % 3), false, false);
        }

        assertEquals(List.of(), lines());
    }

    @Test
    void browserThatSendsRefererIsNotAgentPacing() {
        for (int burst = 0; burst < 12; burst++) {
            now.addAndGet(20_000);
            sensor.observed(CALLER, "GET", "/page" + burst, "/page" + burst, false, burst > 0);
        }

        assertEquals(List.of(), lines());
    }

    @Test
    void fivePagesFetchedExactlyTwiceAtOnceIsTwinPageFetch() {
        for (int page = 0; page < 5; page++) {
            now.addAndGet(30_000);
            sensor.observed(CALLER, "GET", "/page", "/page?id=" + page, false, false);
            now.addAndGet(300);
            sensor.observed(CALLER, "GET", "/page", "/page?id=" + page, false, false);
        }

        List<String> events = lines("TWIN_PAGE_FETCH");
        assertEquals(1, events.size(), lines().toString());
        assertTrue(events.get(0).contains("\"pages\":\"5\""), events.get(0));
    }

    @Test
    void repeatsSlowerThanTheGapOrMoreThanTwiceAreNotTwins() {
        for (int page = 0; page < 5; page++) {
            // The same address after 3 s: a refresh, not a pair.
            sensor.observed(CALLER, "GET", "/slow", "/slow?id=" + page, false, false);
            now.addAndGet(3_000);
            sensor.observed(CALLER, "GET", "/slow", "/slow?id=" + page, false, false);
            // Three requests at once: scanner repeats.
            for (int i = 0; i < 3; i++) {
                sensor.observed(CALLER, "GET", "/fast", "/fast?id=" + page, false, false);
            }
            // A POST is not a page fetch.
            sensor.observed(CALLER, "POST", "/post", "/post?id=" + page, false, false);
            sensor.observed(CALLER, "POST", "/post", "/post?id=" + page, false, false);
            now.addAndGet(30_000);
        }

        assertEquals(List.of(), lines("TWIN_PAGE_FETCH"));
    }

    @Test
    void callersAreCountedSeparatelyAndTrackedUpToTheLimit() {
        for (int caller = 0; caller < 10; caller++) {
            for (int i = 0; i < 30; i++) {
                sensor.observed("10.0.1." + caller, "GET", "/guess-" + i, "/guess-" + i, true, false);
            }
        }

        assertEquals(List.of(), lines());
        assertEquals(3, sensor.trackedCallers());
    }

    @Test
    void disabledSensorRaisesNothingAndTracksNobody() {
        SessionRhythmSensor off = sensor(false, 3);
        for (int i = 0; i < 200; i++) {
            off.observed(CALLER, "GET", "/guess-" + i, "/guess-" + i, true, false);
        }

        assertEquals(List.of(), lines());
        assertEquals(0, off.trackedCallers());
    }

    private List<String> lines() {
        return List.copyOf(log.list).stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    private List<String> lines(String eventType) {
        return lines().stream().filter(line -> line.contains("\"event\":\"" + eventType + "\"")).toList();
    }
}
