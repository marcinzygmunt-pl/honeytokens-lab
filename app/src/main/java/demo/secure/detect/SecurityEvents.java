package demo.secure.detect;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micronaut.context.annotation.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.EnumMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * The only place that sends an event: one JSON line through the {@code SECURITY_EVENT} logger, and
 * a counter.
 *
 * <p>The write is synchronous, without a buffer in the application. Someone running code in the
 * process can switch the sensors off, so the event should leave the process before they do.
 */
@Context
public class SecurityEvents {

    public static final String LOGGER_NAME = "SECURITY_EVENT";

    private static final Logger LOG = LoggerFactory.getLogger(LOGGER_NAME);

    private final Map<SecurityEvent.Type, Counter> counters = new EnumMap<>(SecurityEvent.Type.class);
    private final Map<SecurityEvent.Type, Counter> maintenanceCounters = new EnumMap<>(SecurityEvent.Type.class);

    /**
     * All series are created at startup with the value 0, hence {@code @Context} instead of a lazy
     * {@code @Singleton}. The alert rule looks at the increase of a counter, and a series that appears
     * together with its first event has no increase.
     */
    public SecurityEvents(MeterRegistry registry) {
        for (SecurityEvent.Type type : SecurityEvent.Type.values()) {
            counters.put(type, counter(registry, type, false));
            maintenanceCounters.put(type, counter(registry, type, true));
        }
    }

    private static Counter counter(MeterRegistry registry, SecurityEvent.Type type, boolean maintenance) {
        return Counter.builder("security.events")
                .description("Security events from the sensors in the application")
                .tag("type", type.name())
                .tag("maintenance", Boolean.toString(maintenance))
                .register(registry);
    }

    /** Never throws: a sensor must not break a read for a real user. */
    public void raise(SecurityEvent event) {
        try {
            LOG.warn(toJson(event));
            (event.maintenance() ? maintenanceCounters : counters).get(event.type()).increment();
        } catch (RuntimeException e) {
            // Deliberately no retry and no logging of event details through another channel.
        }
    }

    static String toJson(SecurityEvent event) {
        StringBuilder json = new StringBuilder(160)
                .append("{\"event\":\"").append(event.type().name())
                .append("\",\"time\":\"").append(event.time())
                .append("\",\"maintenance\":").append(event.maintenance());
        // A fixed field order is easier to read.
        new TreeMap<>(event.details()).forEach((key, value) -> {
            json.append(",\"");
            escape(json, key);
            json.append("\":\"");
            escape(json, value);
            json.append('"');
        });
        return json.append('}').toString();
    }

    private static void escape(StringBuilder out, String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
    }
}
