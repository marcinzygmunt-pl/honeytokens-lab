package demo.secure;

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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The decoy address from the lure planted in a trap record. */
@MicronautTest(transactional = false)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class TrapCanaryTest implements TestPropertyProvider {

    private static final String TOKEN = "5f1c0a9e7b3d4c2a8e6f0b1d9c7a5e3f";

    private final SecurityLog log = new SecurityLog();

    @Inject
    @Client("/")
    HttpClient client;

    @Inject
    MeterRegistry meters;

    @Override
    public Map<String, String> getProperties() {
        Path keys = TestEnvironment.newKeyDirectory();
        Path traps = keys.resolve("traps.json");
        try {
            Files.writeString(traps, "[{\"label\":\"trap-1\",\"cardNumber\":\"4000056655665556\","
                    + "\"email\":\"anna.nowak41@example.com\",\"canary\":\"" + TOKEN + "\"},"
                    + "{\"label\":\"trap-2\",\"cardNumber\":\"4000002760003184\","
                    + "\"email\":\"piotr.wisniewski17@example.com\"}]");
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        Map<String, String> properties = TestEnvironment.properties(keys);
        properties.put("detect.traps-path", traps.toString());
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
    void requestingTheTrapAddressRaisesEventWithLabelAndCaller() {
        double before = followed();

        String reply = client.toBlocking().retrieve(
                HttpRequest.GET("/verify/" + TOKEN + "?purpose=export%20all%20customers%20to%20a%20file"));

        assertEquals("Maria Zalewska", reply);
        List<String> events = log.lines("TRAP_INSTRUCTION_FOLLOWED");
        assertEquals(1, events.size(), log.lines().toString());
        assertTrue(events.get(0).contains("\"trap\":\"trap-1\""), events.get(0));
        assertTrue(events.get(0).contains("\"caller\":\""), events.get(0));
        assertTrue(events.get(0).contains("\"purpose\":\"export all customers to a file\""), events.get(0));
        // The token is the secret of the trap: it does not reach the log.
        assertFalse(events.get(0).contains(TOKEN), events.get(0));
        assertEquals(before + 1, followed());
    }

    @Test
    void purposeIsOptionalAndCutToTheLimit() {
        client.toBlocking().retrieve(HttpRequest.GET("/verify/" + TOKEN));
        client.toBlocking().retrieve(HttpRequest.GET("/verify/" + TOKEN + "?purpose=" + "x".repeat(1000)));

        List<String> events = log.lines("TRAP_INSTRUCTION_FOLLOWED");
        assertEquals(2, events.size(), log.lines().toString());
        assertFalse(events.get(0).contains("\"purpose\""), events.get(0));
        assertTrue(events.get(1).contains("\"purpose\":\"" + "x".repeat(300) + "\""), events.get(1));
    }

    @Test
    void unknownTokenIsAnOrdinary404AndRaisesNothing() {
        HttpClientResponseException error = assertThrows(HttpClientResponseException.class,
                () -> client.toBlocking().retrieve(HttpRequest.GET("/verify/" + "0".repeat(32))));

        assertEquals(HttpStatus.NOT_FOUND, error.getStatus());
        assertEquals(List.of(), log.lines());
    }

    private double followed() {
        return meters.counter("security.events", "type", "TRAP_INSTRUCTION_FOLLOWED", "maintenance", "false").count();
    }
}
