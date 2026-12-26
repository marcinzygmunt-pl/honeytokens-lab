package demo.secure;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.core.read.ListAppender;
import demo.secure.customer.CustomerService;
import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.test.support.TestPropertyProvider;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@MicronautTest(transactional = false)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class CustomerFlowTest implements TestPropertyProvider {

    private static final String CARD_NUMBER = "4111111111111111";
    private static final String EXPIRY = "12/30";
    private static final String EMAIL = "jan.kowalski@example.com";

    private final ListAppender<ILoggingEvent> logs = new ListAppender<>();

    @Inject
    @Client("/")
    HttpClient client;

    @Inject
    CustomerService service;

    @Override
    public Map<String, String> getProperties() {
        return TestEnvironment.properties(TestEnvironment.newKeyDirectory());
    }

    @BeforeAll
    void captureLogs() {
        logs.start();
        rootLogger().addAppender(logs);
    }

    @AfterAll
    void releaseLogs() {
        rootLogger().detachAppender(logs);
    }

    @BeforeEach
    void emptyTable() throws SQLException {
        try (Connection connection = TestEnvironment.rawConnection();
             Statement statement = connection.createStatement()) {
            statement.execute("TRUNCATE customer");
        }
    }

    @Test
    void databaseHoldsOnlyCiphertext() throws SQLException {
        HttpResponse<Map> response = register("Jan Kowalski", CARD_NUMBER, EMAIL);

        assertEquals(HttpStatus.CREATED, response.getStatus());
        try (Connection connection = TestEnvironment.rawConnection();
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery(
                     "SELECT full_name, card_number, expiry, email, card_number_bidx, email_bidx FROM customer")) {
            assertTrue(row.next());
            String fullName = new String(row.getBytes("full_name"), ISO_8859_1);
            assertFalse(fullName.contains("Kowalski"));
            assertEquals("Jan Kowalski".length() + 33, row.getBytes("full_name").length);
            String cardNumber = new String(row.getBytes("card_number"), ISO_8859_1);
            String email = new String(row.getBytes("email"), ISO_8859_1);
            assertFalse(cardNumber.contains(CARD_NUMBER));
            assertFalse(email.contains("kowalski"));
            assertEquals(CARD_NUMBER.length() + 33, row.getBytes("card_number").length);
            assertEquals(EXPIRY.length() + 33, row.getBytes("expiry").length);
            assertEquals(16, row.getBytes("card_number_bidx").length);
            assertEquals(16, row.getBytes("email_bidx").length);
        }
    }

    @Test
    void searchFindsCustomerAndMasksData() {
        register("Jan Kowalski", CARD_NUMBER, EMAIL);

        Map<?, ?> found = search(CARD_NUMBER).body();

        assertEquals("Jan Kowalski", found.get("fullName"));
        assertEquals("************1111", found.get("cardNumber"));
        assertEquals("j***@example.com", found.get("email"));
    }

    @Test
    void secondRegistrationOfSameCardNumberIsConflict() {
        register("Jan Kowalski", CARD_NUMBER, EMAIL);

        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
                () -> register("Someone Else", CARD_NUMBER, "someone.else@example.com"));

        assertEquals(HttpStatus.CONFLICT, e.getStatus());
    }

    /** The "does it exist" check loses the race; then the unique index does its job. */
    @Test
    void concurrentRegistrationsOfSameCardNumberCreateExactlyOneRow() {
        List<Integer> statuses = Flux.range(0, 8)
                .flatMap(i -> Mono.from(client.exchange(registration("Jan " + i, CARD_NUMBER, EMAIL), Map.class))
                        .map(response -> response.code())
                        .onErrorResume(HttpClientResponseException.class,
                                e -> Mono.just(e.getStatus().getCode())), 8)
                .collectList()
                .block();

        assertEquals(1, statuses.stream().filter(code -> code == 201).count(), statuses.toString());
        assertEquals(7, statuses.stream().filter(code -> code == 409).count(), statuses.toString());
    }

    @Test
    void unknownCardNumberIsNotFound() {
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
                () -> search("5555555555554444"));

        assertEquals(HttpStatus.NOT_FOUND, e.getStatus());
    }

    @Test
    void findsByEmailRegardlessOfCaseAndSpaces() {
        register("Jan Kowalski", CARD_NUMBER, "Jan.Kowalski@Example.com");
        register("Anna Kowalska", "5555555555554444", EMAIL);

        List<String> cardNumbers = service.findByEmail("  JAN.KOWALSKI@example.COM ")
                .map(customer -> customer.cardNumber())
                .sort()
                .collectList()
                .block();

        assertEquals(List.of(CARD_NUMBER, "5555555555554444"), cardNumbers);
    }

    @Test
    void rejectsInvalidInputWithoutEchoingIt() {
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
                () -> register("Jan Kowalski", "411111111111111X", EMAIL));

        assertEquals(HttpStatus.BAD_REQUEST, e.getStatus());
        assertFalse(e.getResponse().getBody(String.class).orElse("").contains("411111111111111X"));
    }

    @Test
    void fullNameWithMarkupIsRejected() {
        // The API returns the name as it was sent, so markup is refused on input (stored XSS).
        HttpClientResponseException e = assertThrows(HttpClientResponseException.class,
                () -> register("<script>alert(1)</script>", CARD_NUMBER, EMAIL));

        assertEquals(HttpStatus.BAD_REQUEST, e.getStatus());
    }

    @Test
    void fullNameWithDiacriticsAndPunctuationIsAccepted() {
        HttpResponse<Map> response = register("Zdzisław O'Brien-Nowak", CARD_NUMBER, EMAIL);

        assertEquals(HttpStatus.CREATED, response.getStatus());
    }

    @Test
    void logsContainNoCardNumberOrEmail() {
        register("Jan Kowalski", CARD_NUMBER, EMAIL);
        search(CARD_NUMBER);
        assertThrows(HttpClientResponseException.class, () -> register("Jan Kowalski", CARD_NUMBER, EMAIL));

        for (ILoggingEvent event : List.copyOf(logs.list)) {
            StringBuilder text = new StringBuilder(event.getFormattedMessage());
            for (IThrowableProxy t = event.getThrowableProxy(); t != null; t = t.getCause()) {
                text.append(' ').append(t.getMessage());
            }
            assertFalse(text.toString().contains(CARD_NUMBER), event.getLoggerName());
            assertFalse(text.toString().toLowerCase().contains("kowalski@"), event.getLoggerName());
        }
    }

    @Test
    void applicationDoesNotStartWithoutKeyset() {
        Map<String, String> properties = getProperties();
        properties.put("crypto.aead-keyset-path", Path.of("missing", "aead.json").toString());

        Exception e = assertThrows(Exception.class, () -> ApplicationContext.run(Map.copyOf(properties)).close());

        StringBuilder messages = new StringBuilder();
        for (Throwable t = e; t != null; t = t.getCause()) {
            messages.append(t.getMessage()).append('\n');
        }
        assertTrue(messages.toString().contains("Keyset file not found"), messages.toString());
    }

    private HttpResponse<Map> register(String fullName, String cardNumber, String email) {
        return client.toBlocking().exchange(registration(fullName, cardNumber, email), Map.class);
    }

    private static HttpRequest<?> registration(String fullName, String cardNumber, String email) {
        return HttpRequest.POST("/customers", Map.of("fullName", fullName, "cardNumber", cardNumber, "expiry", EXPIRY, "email", email));
    }

    private HttpResponse<Map> search(String cardNumber) {
        return client.toBlocking().exchange(
                HttpRequest.POST("/customers/search", Map.of("cardNumber", cardNumber)), Map.class);
    }

    private static Logger rootLogger() {
        return (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    }
}
