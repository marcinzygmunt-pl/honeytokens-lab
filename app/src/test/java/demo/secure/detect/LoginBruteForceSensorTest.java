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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** No database, no HTTP: failed logins per caller and the limit on tracked addresses. */
class LoginBruteForceSensorTest {

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final LoginBruteForceSensor sensor =
            new LoginBruteForceSensor(new SecurityEvents(registry), Duration.ofMinutes(1), 5, 3);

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
    void callersAreCountedSeparately() {
        for (int i = 0; i < 5; i++) {
            sensor.attempted("10.0.0.1", false);
            sensor.attempted("10.0.0.2", false);
        }
        assertEquals(List.of(), lines());

        sensor.attempted("10.0.0.1", false);

        assertEquals(1, lines().size());
        assertTrue(lines().get(0).contains("\"event\":\"LOGIN_BRUTE_FORCE\""), lines().toString());
        assertTrue(lines().get(0).contains("\"caller\":\"10.0.0.1\""), lines().toString());
        assertEquals(1.0, registry.counter("security.events", "type", "LOGIN_BRUTE_FORCE", "maintenance", "false").count());
    }

    @Test
    void successfulLoginsAreNotCounted() {
        for (int i = 0; i < 50; i++) {
            sensor.attempted("10.0.0.1", true);
        }

        assertEquals(List.of(), lines());
        assertEquals(0, sensor.trackedCallers());
    }

    @Test
    void tracksOnlyLimitedNumberOfCallers() {
        for (int i = 0; i < 100; i++) {
            sensor.attempted("10.0.1." + i, false);
        }

        assertEquals(3, sensor.trackedCallers());
    }

    private List<String> lines() {
        return List.copyOf(log.list).stream().map(ILoggingEvent::getFormattedMessage).toList();
    }
}
