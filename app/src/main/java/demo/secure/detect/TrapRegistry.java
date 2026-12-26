package demo.secure.detect;

import demo.secure.crypto.CardNumberConverter;
import demo.secure.crypto.EmailConverter;
import io.micronaut.context.annotation.Value;
import io.micronaut.core.annotation.Nullable;
import io.micronaut.core.type.Argument;
import io.micronaut.serde.ObjectMapper;
import io.micronaut.serde.annotation.Serdeable;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The list of trap records, read from a file at startup. In the database a trap looks like any real
 * record, so the list is kept outside the database, next to the keys.
 */
@Singleton
public class TrapRegistry {

    private static final Logger LOG = LoggerFactory.getLogger(TrapRegistry.class);

    /** Column (encryption context) -> plaintext value -> trap label. */
    private final Map<String, Map<String, String>> byColumn;

    /** Token of the decoy address -> label of the trap that carries it. */
    private final Map<String, String> canaries;

    public TrapRegistry(@Value("${detect.traps-path:keys/traps.json}") String path, ObjectMapper mapper) {
        this(load(Path.of(path), mapper));
    }

    public TrapRegistry(List<Trap> traps) {
        Map<String, String> cardNumbers = new HashMap<>();
        Map<String, String> emails = new HashMap<>();
        Map<String, String> tokens = new HashMap<>();
        for (Trap trap : traps) {
            cardNumbers.put(trap.cardNumber(), trap.label());
            emails.put(trap.email().toLowerCase(Locale.ROOT), trap.label());
            if (trap.canary() != null) {
                tokens.put(trap.canary(), trap.label());
            }
        }
        // A plain HashMap, not Map.copyOf: the immutable JDK map probes neighbouring slots linearly,
        // so with similar keys a lookup that misses can take noticeably longer.
        byColumn = Map.of(CardNumberConverter.CONTEXT, Collections.unmodifiableMap(cardNumbers),
                EmailConverter.CONTEXT, Collections.unmodifiableMap(emails));
        canaries = Collections.unmodifiableMap(tokens);
    }

    /** Trap values for a column; an empty map when the column has no traps. */
    public Map<String, String> forColumn(String column) {
        return byColumn.getOrDefault(column, Map.of());
    }

    /** Label of the trap that owns the token from the decoy address. */
    public Optional<String> canaryOwner(String token) {
        return Optional.ofNullable(canaries.get(token));
    }

    private static List<Trap> load(Path file, ObjectMapper mapper) {
        List<Trap> traps = read(file, mapper);
        if (traps.isEmpty()) {
            LOG.warn("The trap list is empty ({}): the trap record sensor will detect nothing. "
                    + "Create traps: ./gradlew seedTraps", file);
        } else {
            LOG.info("Trap records loaded: {}", traps.size());
        }
        return traps;
    }

    /** A missing file means an empty list. */
    public static List<Trap> read(Path file, ObjectMapper mapper) {
        if (!Files.exists(file)) {
            return List.of();
        }
        try {
            return mapper.readValue(Files.readAllBytes(file), Argument.listOf(Trap.class));
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the trap list: " + file, e);
        }
    }

    /**
     * The expiry date is not a trap: it has a few dozen possible values, so it would match real cards.
     *
     * @param canary token of the decoy address if the record carries a lure for an AI agent, otherwise {@code null}
     */
    @Serdeable
    public record Trap(String label, String cardNumber, String email, @Nullable String canary) {

        @Override
        public String toString() {
            return "Trap[" + label + "]";
        }
    }
}
