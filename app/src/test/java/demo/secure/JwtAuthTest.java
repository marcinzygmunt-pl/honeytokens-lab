package demo.secure;

import demo.secure.detect.DecoyEndpointController;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpRequest;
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

/** The application with authentication on: login, JWT, roles and the sensors that count per account. */
@MicronautTest(transactional = false)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class JwtAuthTest implements TestPropertyProvider {

    private static final String USER_PASSWORD = "anna-test-password";

    private final SecurityLog log = new SecurityLog();

    @Inject
    @Client("/")
    HttpClient client;

    @Override
    public Map<String, String> getProperties() {
        Map<String, String> properties = TestEnvironment.properties(TestEnvironment.newKeyDirectory());
        properties.put("micronaut.security.enabled", "true");
        properties.put("micronaut.security.token.jwt.signatures.secret.generator.secret",
                "test-only-secret-0123456789-abcdef");
        properties.put("auth.users", "anna:" + USER_PASSWORD + ":ROLE_USER, boss:boss-test-password:ROLE_ADMIN");
        properties.put("detect.search.miss-threshold", "3");
        properties.put("detect.rhythm.burst.not-found-threshold", "5");
        properties.put("detect.login.fail-threshold", "3");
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
    void withoutTokenCustomerApiAnswers401() {
        assertEquals(HttpStatus.UNAUTHORIZED, status(search(null)));
        assertEquals(HttpStatus.UNAUTHORIZED, status(HttpRequest.GET("/admin/rotation")));
    }

    @Test
    void wrongPasswordUnknownLoginAndForgedTokenAreRejected() {
        assertEquals(HttpStatus.UNAUTHORIZED, status(login("anna", "wrong-password")));
        assertEquals(HttpStatus.UNAUTHORIZED, status(login("nobody", USER_PASSWORD)));

        // The same token with a replaced signature.
        String token = token("anna", USER_PASSWORD);
        String forged = token.substring(0, token.lastIndexOf('.') + 1) + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assertEquals(HttpStatus.UNAUTHORIZED, status(search(forged)));
    }

    @Test
    void userTokenOpensCustomerApiButNotAdmin() {
        String token = token("anna", USER_PASSWORD);

        // 404 from the controller: the request passed authentication, there is no such customer.
        assertEquals(HttpStatus.NOT_FOUND, status(search(token)));
        assertEquals(HttpStatus.FORBIDDEN, status(HttpRequest.GET("/admin/rotation").bearerAuth(token)));
    }

    @Test
    void adminTokenOpensAdmin() {
        String body = client.toBlocking().retrieve(
                HttpRequest.GET("/admin/rotation").bearerAuth(token("boss", "boss-test-password")));

        assertTrue(body.contains("primaryKeyId"), body);
    }

    @Test
    void loginBruteForceIsCountedPerAddressAndSuccessDoesNotCount() {
        // A threshold of 3 fires on the fourth attempt in the window (count > threshold).
        for (int i = 0; i < 5; i++) {
            status(login("anna", "wrong-password-" + i));
        }
        assertEquals(1, log.lines("LOGIN_BRUTE_FORCE").size(), log.lines().toString());

        log.clear();
        token("anna", USER_PASSWORD);
        assertEquals(List.of(), log.lines("LOGIN_BRUTE_FORCE"));
    }

    @Test
    void searchProbingIsCountedPerAccountNotPerAddress() {
        String token = token("anna", USER_PASSWORD);
        for (int i = 0; i < 5; i++) {
            status(search(token));
        }

        List<String> events = log.lines("SEARCH_PROBING");
        assertEquals(1, events.size(), log.lines().toString());
        assertTrue(events.get(0).contains("\"caller\":\"user:anna\""), events.get(0));
    }

    @Test
    void decoyAnswersWithoutTokenAndNamesTheAccountWhenTokenIsSent() {
        assertEquals(HttpStatus.FORBIDDEN, status(HttpRequest.GET(DecoyEndpointController.PATH)));
        assertEquals(HttpStatus.FORBIDDEN,
                status(HttpRequest.GET(DecoyEndpointController.PATH).bearerAuth(token("anna", USER_PASSWORD))));

        List<String> events = log.lines("DECOY_ENDPOINT_USED");
        assertEquals(2, events.size(), log.lines().toString());
        assertFalse(events.get(0).contains("\"subject\""), events.get(0));
        assertTrue(events.get(1).contains("\"subject\":\"anna\""), events.get(1));
    }

    @Test
    void apiDescriptionIsPublicAndDescribesLogin() {
        String document = client.toBlocking().retrieve(HttpRequest.GET("/openapi.json"));

        assertTrue(document.contains("\"/login\""), document);
        assertTrue(document.contains("\"securitySchemes\""), document);
        assertTrue(document.contains("\"" + DecoyEndpointController.PATH + "\""), document);
    }

    @Test
    void healthDetailsAreAdminOnly() {
        // /health shows the database address and version and the disk.
        assertEquals(HttpStatus.UNAUTHORIZED, status(HttpRequest.GET("/health")));
        assertEquals(HttpStatus.FORBIDDEN,
                status(HttpRequest.GET("/health").bearerAuth(token("anna", USER_PASSWORD))));

        String body = client.toBlocking().retrieve(
                HttpRequest.GET("/health").bearerAuth(token("boss", "boss-test-password")));
        assertTrue(body.contains("\"status\""), body);
    }

    @Test
    void unknownAddressesStay404AndStillCountAsForcedBrowsing() {
        for (int i = 0; i < 12; i++) {
            assertEquals(HttpStatus.NOT_FOUND, status(HttpRequest.GET("/no-such-page-" + i)));
        }

        assertEquals(1, log.lines("FORCED_BROWSING").size(), log.lines().toString());
    }

    private static MutableHttpRequest<?> login(String username, String password) {
        return HttpRequest.POST("/login", Map.of("username", username, "password", password));
    }

    private String token(String username, String password) {
        Map<?, ?> reply = client.toBlocking().retrieve(login(username, password), Map.class);
        return (String) reply.get("access_token");
    }

    private static MutableHttpRequest<?> search(String token) {
        MutableHttpRequest<?> request = HttpRequest.POST("/customers/search", Map.of("cardNumber", "4000056655665556"));
        return token == null ? request : request.bearerAuth(token);
    }

    private HttpStatus status(HttpRequest<?> request) {
        HttpClientResponseException error = assertThrows(HttpClientResponseException.class,
                () -> client.toBlocking().retrieve(request));
        return error.getStatus();
    }
}
