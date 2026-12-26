package demo.secure;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import demo.secure.detect.SecurityEvents;
import org.slf4j.LoggerFactory;

import java.util.List;

/** Listens to the SECURITY_EVENT logger: the tests check what really left the application. */
final class SecurityLog implements AutoCloseable {

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final Logger logger = (Logger) LoggerFactory.getLogger(SecurityEvents.LOGGER_NAME);

    SecurityLog() {
        appender.start();
        logger.addAppender(appender);
    }

    void clear() {
        appender.list.clear();
    }

    List<String> lines() {
        return List.copyOf(appender.list).stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    List<String> lines(String eventType) {
        return lines().stream().filter(line -> line.contains("\"event\":\"" + eventType + "\"")).toList();
    }

    @Override
    public void close() {
        logger.detachAppender(appender);
    }
}
