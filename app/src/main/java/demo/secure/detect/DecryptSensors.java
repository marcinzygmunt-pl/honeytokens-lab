package demo.secure.detect;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micronaut.context.annotation.Value;
import jakarta.inject.Singleton;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;

/**
 * Sensors on the decryption path. The converter knows only the column and the decrypted value,
 * without the row ID or the caller, so that is all the sensors know.
 */
@Singleton
public class DecryptSensors {

    private final TrapRegistry traps;
    private final SecurityEvents events;
    private final MaintenanceWindow maintenance;
    private final MeterRegistry registry;
    private final Duration window;
    private final long threshold;
    private final boolean enabled;

    public DecryptSensors(TrapRegistry traps,
                          SecurityEvents events,
                          MaintenanceWindow maintenance,
                          MeterRegistry registry,
                          @Value("${detect.decrypt.window:1m}") Duration window,
                          @Value("${detect.decrypt.threshold:100}") long threshold,
                          @Value("${detect.enabled:true}") boolean enabled) {
        this.traps = traps;
        this.events = events;
        this.maintenance = maintenance;
        this.registry = registry;
        this.window = window;
        this.threshold = threshold;
        this.enabled = enabled;
    }

    /** Called once per converter, at startup: the hot path has no lookup by column name. */
    public Column column(String name) {
        return new Column(name);
    }

    public final class Column {

        private final String name;
        private final Counter decryptions;
        private final SlidingWindowCounter rate;
        private final Map<String, String> trapValues;

        private Column(String name) {
            this.name = name;
            this.decryptions = Counter.builder("crypto.decrypt").tag("column", name).register(registry);
            this.rate = new SlidingWindowCounter(window, threshold);
            this.trapValues = traps.forColumn(name);
        }

        /** One decryption: counter, window and a check in the trap map. Logs only when there is an event. */
        public void decrypted(String plain) {
            if (!enabled) {
                return;
            }
            decryptions.increment();
            if (rate.hit()) {
                raise(SecurityEvent.Type.DECRYPT_RATE_EXCEEDED,
                        Map.of("column", name, "threshold", Long.toString(threshold), "window", window.toString()));
            }
            String trap = trapValues.get(plain);
            if (trap != null) {
                raise(SecurityEvent.Type.TRAP_RECORD_READ, Map.of("column", name, "trap", trap));
            }
        }

        private void raise(SecurityEvent.Type type, Map<String, String> details) {
            events.raise(new SecurityEvent(type, Instant.now(), maintenance.active(), details));
        }
    }
}
