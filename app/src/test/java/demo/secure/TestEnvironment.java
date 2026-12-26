package demo.secure;

import demo.secure.crypto.Keysets;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;

/** One PostgreSQL container for all tests and fresh keysets in a temporary directory. */
final class TestEnvironment {

    // Every test context keeps its own connection pool.
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17")
            .withCommand("postgres", "-c", "max_connections=500");

    private TestEnvironment() {
    }

    static Path newKeyDirectory() {
        try {
            Path dir = Files.createTempDirectory("keys-test-");
            Keysets.write(Keysets.newAeadKeyset(), dir.resolve(Keysets.AEAD_FILE));
            Keysets.write(Keysets.newPrfKeyset(), dir.resolve(Keysets.PRF_FILE));
            return dir;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static Map<String, String> properties(Path keys) {
        POSTGRES.start();
        String address = POSTGRES.getHost() + ":" + POSTGRES.getFirstMappedPort() + "/" + POSTGRES.getDatabaseName();
        Map<String, String> properties = new HashMap<>();
        properties.put("datasources.default.url", "jdbc:postgresql://" + address);
        properties.put("datasources.default.username", POSTGRES.getUsername());
        properties.put("datasources.default.password", POSTGRES.getPassword());
        properties.put("r2dbc.datasources.default.url", "r2dbc:pool:postgresql://" + address);
        properties.put("r2dbc.datasources.default.username", POSTGRES.getUsername());
        properties.put("r2dbc.datasources.default.password", POSTGRES.getPassword());
        properties.put("crypto.aead-keyset-path", keys.resolve(Keysets.AEAD_FILE).toString());
        properties.put("crypto.prf-keyset-path", keys.resolve(Keysets.PRF_FILE).toString());
        properties.put("micronaut.server.port", "-1");
        return properties;
    }

    /** A raw JDBC connection: shows the data the way someone with database access sees it. */
    static Connection rawConnection() throws SQLException {
        POSTGRES.start();
        return DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
    }
}
