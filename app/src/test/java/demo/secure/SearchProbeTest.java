package demo.secure;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.test.support.TestPropertyProvider;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Over HTTP, with the real caller address. */
@MicronautTest(transactional = false)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class SearchProbeTest implements TestPropertyProvider {

    private static final int MISS_THRESHOLD = 5;
    private static final String KNOWN_CARD = "4111111111111111";

    private final SecurityLog log = new SecurityLog();

    @Inject
    @Client("/")
    HttpClient client;

    @Override
    public Map<String, String> getProperties() {
        Map<String, String> properties = TestEnvironment.properties(TestEnvironment.newKeyDirectory());
        properties.put("detect.search.miss-threshold", Integer.toString(MISS_THRESHOLD));
        properties.put("detect.search.window", "10m");
        return properties;
    }

    @AfterAll
    void release() {
        log.close();
    }

    @Test
    void seriesOfMissesRaisesOneEventAndSeriesOfHitsDoesNot() throws SQLException {
        try (Connection connection = TestEnvironment.rawConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("TRUNCATE customer");
        }
        client.toBlocking().exchange(HttpRequest.POST("/customers", Map.of(
                "fullName", "Jan Kowalski", "cardNumber", KNOWN_CARD, "expiry", "12/30", "email", "jan@example.com")));
        log.clear();

        // The same number of searches, all of them hits: silence.
        for (int i = 0; i < 3 * MISS_THRESHOLD; i++) {
            assertEquals(HttpStatus.OK, search(KNOWN_CARD));
        }
        assertEquals(List.of(), log.lines());

        // Guessing: silence up to the threshold, then one event.
        for (int i = 0; i < MISS_THRESHOLD; i++) {
            assertEquals(HttpStatus.NOT_FOUND, search("49999999999900" + (10 + i)));
        }
        assertEquals(List.of(), log.lines());

        for (int i = 0; i < 2 * MISS_THRESHOLD; i++) {
            search("49999999999901" + (10 + i));
        }

        List<String> events = log.lines("SEARCH_PROBING");
        assertEquals(1, events.size(), log.lines().toString());
        assertTrue(events.get(0).contains("\"caller\":\"127.0.0.1\""), events.get(0));
        assertFalse(events.get(0).contains("4999999999990"), events.get(0));
    }

    private HttpStatus search(String cardNumber) {
        HttpRequest<?> request = HttpRequest.POST("/customers/search", Map.of("cardNumber", cardNumber));
        if (cardNumber.equals(KNOWN_CARD)) {
            return client.toBlocking().exchange(request, Map.class).getStatus();
        }
        return assertThrows(HttpClientResponseException.class,
                () -> client.toBlocking().exchange(request, Map.class)).getStatus();
    }
}
