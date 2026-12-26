package demo.secure.auth;

import demo.secure.detect.LoginBruteForceSensor;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.annotation.Value;
import io.micronaut.core.annotation.NonNull;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.server.util.HttpClientAddressResolver;
import io.micronaut.security.authentication.AuthenticationFailureReason;
import io.micronaut.security.authentication.AuthenticationRequest;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.authentication.provider.HttpRequestAuthenticationProvider;
import jakarta.inject.Singleton;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Accounts for signing in: a list from the configuration, {@code login:password:ROLE}, separated by commas.
 * The passwords are plain text in an environment variable. That is enough for a lab with made-up
 * accounts; in production use an identity provider or a database with password hashes.
 *
 * <p>Exists only with authentication switched on ({@code AUTH_ENABLED=true}).
 */
@Singleton
@Requires(property = "micronaut.security.enabled", value = "true")
public class DemoAccounts<B> implements HttpRequestAuthenticationProvider<B> {

    public static final String ROLE_USER = "ROLE_USER";
    public static final String ROLE_ADMIN = "ROLE_ADMIN";

    private record Account(byte[] password, String role) {
    }

    private final Map<String, Account> accounts = new HashMap<>();
    private final LoginBruteForceSensor sensor;
    private final HttpClientAddressResolver addresses;

    public DemoAccounts(@Value("${auth.users:}") String users, LoginBruteForceSensor sensor,
                        HttpClientAddressResolver addresses) {
        this.sensor = sensor;
        this.addresses = addresses;
        for (String entry : users.split(",")) {
            if (entry.isBlank()) {
                continue;
            }
            String[] parts = entry.trim().split(":", 3);
            if (parts.length != 3 || parts[0].isBlank() || parts[1].isEmpty()
                    || !(parts[2].equals(ROLE_USER) || parts[2].equals(ROLE_ADMIN))) {
                // Without the entry itself: it contains a password.
                throw new IllegalArgumentException(
                        "auth.users: every entry must be login:password:ROLE_USER or login:password:ROLE_ADMIN");
            }
            accounts.put(parts[0], new Account(parts[1].getBytes(StandardCharsets.UTF_8), parts[2]));
        }
        if (accounts.isEmpty()) {
            throw new IllegalArgumentException("Authentication is on, but auth.users has no accounts");
        }
    }

    @Override
    public @NonNull AuthenticationResponse authenticate(@Nullable HttpRequest<B> request,
                                                        @NonNull AuthenticationRequest<String, String> credentials) {
        Account account = accounts.get(credentials.getIdentity());
        byte[] given = String.valueOf(credentials.getSecret()).getBytes(StandardCharsets.UTF_8);
        // Constant-time comparison, also for an unknown login.
        boolean matches = MessageDigest.isEqual(account != null ? account.password() : given, given) && account != null;
        observe(request, matches);
        return matches
                ? AuthenticationResponse.success(credentials.getIdentity(), List.of(account.role()))
                : AuthenticationResponse.failure(AuthenticationFailureReason.CREDENTIALS_DO_NOT_MATCH);
    }

    private void observe(@Nullable HttpRequest<B> request, boolean success) {
        if (request == null) {
            return;
        }
        try {
            sensor.attempted(String.valueOf(addresses.resolve(request)), success);
        } catch (RuntimeException e) {
            // A sensor must not break signing in for a real user.
        }
    }
}
