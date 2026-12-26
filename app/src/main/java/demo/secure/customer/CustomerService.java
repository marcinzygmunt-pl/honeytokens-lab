package demo.secure.customer;

import demo.secure.crypto.EmailConverter;
import demo.secure.crypto.FieldCrypto;
import demo.secure.crypto.CardNumberConverter;
import io.r2dbc.spi.R2dbcException;
import jakarta.inject.Singleton;
import jakarta.transaction.Transactional;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.Locale;

/** Values are normalized in one way before they are saved and before the blind index is computed. */
@Singleton
public class CustomerService {

    private static final String UNIQUE_VIOLATION = "23505";

    private final CustomerRepository repository;
    private final FieldCrypto crypto;

    public CustomerService(CustomerRepository repository, FieldCrypto crypto) {
        this.repository = repository;
        this.crypto = crypto;
    }

    @Transactional
    public Mono<Customer> register(String fullName, String cardNumber, String expiry, String email) {
        String normalizedCardNumber = normalizeCardNumber(cardNumber);
        String normalizedEmail = normalizeEmail(email);
        byte[] cardNumberBidx = cardNumberIndex(normalizedCardNumber);
        Customer customer = new Customer(null, fullName, normalizedCardNumber, expiry.strip(), normalizedEmail,
                cardNumberBidx, emailIndex(normalizedEmail), crypto.primaryKeyId());

        return repository.existsByCardNumberBidx(cardNumberBidx)
                .flatMap(exists -> exists
                        ? Mono.<Customer>error(new DuplicateCardNumberException())
                        : repository.save(customer))
                // Two concurrent inserts: the unique index is the final guarantee.
                .onErrorMap(CustomerService::isUniqueViolation, e -> new DuplicateCardNumberException());
    }

    public Mono<Customer> findByCardNumber(String cardNumber) {
        return repository.findByCardNumberBidx(cardNumberIndex(normalizeCardNumber(cardNumber)));
    }

    public Flux<Customer> findByEmail(String email) {
        return repository.findByEmailBidx(emailIndex(normalizeEmail(email)));
    }

    private byte[] cardNumberIndex(String normalizedCardNumber) {
        return crypto.blindIndex(normalizedCardNumber, CardNumberConverter.CONTEXT);
    }

    private byte[] emailIndex(String normalizedEmail) {
        return crypto.blindIndex(normalizedEmail, EmailConverter.CONTEXT);
    }

    private static String normalizeCardNumber(String cardNumber) {
        return cardNumber.strip();
    }

    private static String normalizeEmail(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }

    private static boolean isUniqueViolation(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof R2dbcException r2dbc && UNIQUE_VIOLATION.equals(r2dbc.getSqlState())) {
                return true;
            }
        }
        return false;
    }

    public static class DuplicateCardNumberException extends RuntimeException {
        DuplicateCardNumberException() {
            super("A customer with this card number already exists");
        }
    }
}
