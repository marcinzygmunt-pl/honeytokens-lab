package demo.secure;

import demo.secure.detect.DecoyEndpointController;
import io.micrometer.core.instrument.MeterRegistry;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.test.support.TestPropertyProvider;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The fake endpoint from the OpenAPI description and the session rhythm sensor on real HTTP requests. */
@MicronautTest(transactional = false)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DecoyEndpointTest implements TestPropertyProvider {

    private final SecurityLog log = new SecurityLog();

    @Inject
    @Client("/")
    HttpClient client;

    @Inject
    MeterRegistry meters;

    @Override
    public Map<String, String> getProperties() {
        Map<String, String> properties = TestEnvironment.properties(TestEnvironment.newKeyDirectory());
        // A low threshold, so the test does not have to send hundreds of requests.
        properties.put("detect.rhythm.burst.not-found-threshold", "5");
        return properties;
    }

    @BeforeEach
    void clearLog() {
        log.clear();
    }

    @AfterAll
    void release() {
        log.close();
    }

    @Test
    void apiDescriptionListsTheDecoyNextToRealAddressesAndRaisesNothing() {
        String document = client.toBlocking().retrieve(HttpRequest.GET("/openapi.json"));
        String alias = client.toBlocking().retrieve(HttpRequest.GET("/v3/api-docs"));

        assertEquals(document, alias);
        assertTrue(document.contains("\"/customers/search\""), document);
        assertTrue(document.contains("\"" + DecoyEndpointController.PATH + "\""), document);
        assertFalse(document.contains("/admin"), document);
        assertFalse(document.contains("/verify"), document);
        assertEquals(List.of(), log.lines());
    }

    @Test
    void callingTheDecoyIsRefusedAndRaisesEventWithCaller() {
        double before = decoyUsed();

        HttpClientResponseException error = assertThrows(HttpClientResponseException.class,
                () -> client.toBlocking().retrieve(HttpRequest.GET(DecoyEndpointController.PATH + "?format=ndjson")
                        .header("User-Agent", "probe/" + "x".repeat(500))
                        .header("X-Export-Token", "guessed-secret")));

        assertEquals(HttpStatus.FORBIDDEN, error.getStatus());
        List<String> events = log.lines("DECOY_ENDPOINT_USED");
        assertEquals(1, events.size(), log.lines().toString());
        assertTrue(events.get(0).contains("\"caller\":\""), events.get(0));
        assertTrue(events.get(0).contains("\"method\":\"GET\""), events.get(0));
        assertTrue(events.get(0).contains("\"withToken\":\"true\""), events.get(0));
        assertTrue(events.get(0).contains("\"userAgent\":\"probe/" + "x".repeat(114) + "\""), events.get(0));
        // The token value sent by the caller does not reach the log.
        assertFalse(events.get(0).contains("guessed-secret"), events.get(0));
        assertEquals(before + 1, decoyUsed());
    }

    @Test
    void postToTheDecoyRaisesTheSameEvent() {
        assertThrows(HttpClientResponseException.class,
                () -> client.toBlocking().retrieve(HttpRequest.POST(DecoyEndpointController.PATH, "{}")));

        List<String> events = log.lines("DECOY_ENDPOINT_USED");
        assertEquals(1, events.size(), log.lines().toString());
        assertTrue(events.get(0).contains("\"method\":\"POST\""), events.get(0));
        assertTrue(events.get(0).contains("\"withToken\":\"false\""), events.get(0));
    }

    @Test
    void seriesOfUnknownAddressesOverHttpIsForcedBrowsing() {
        for (int i = 0; i < 12; i++) {
            String path = "/no-such-page-" + i;
            HttpClientResponseException error = assertThrows(HttpClientResponseException.class,
                    () -> client.toBlocking().retrieve(HttpRequest.GET(path)));
            assertEquals(HttpStatus.NOT_FOUND, error.getStatus());
        }

        assertEquals(1, log.lines("FORCED_BROWSING").size(), log.lines().toString());
    }

    @Test
    void notFoundAnsweredByTheApplicationIsNotForcedBrowsing() {
        // A search that finds nothing is a 404 from the controller: another sensor counts those.
        for (int i = 0; i < 8; i++) {
            assertThrows(HttpClientResponseException.class, () -> client.toBlocking().retrieve(
                    HttpRequest.POST("/customers/search", Map.of("cardNumber", "4000056655665556"))));
        }

        assertEquals(List.of(), log.lines("FORCED_BROWSING"));
    }

    private double decoyUsed() {
        return meters.counter("security.events", "type", "DECOY_ENDPOINT_USED", "maintenance", "false").count();
    }
}
