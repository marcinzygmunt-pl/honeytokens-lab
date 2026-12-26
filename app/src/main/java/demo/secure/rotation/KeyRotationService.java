package demo.secure.rotation;

import demo.secure.crypto.FieldCrypto;
import demo.secure.customer.CustomerRepository;
import demo.secure.detect.MaintenanceWindow;
import io.micronaut.context.annotation.Value;
import io.micronaut.data.model.Pageable;
import io.micronaut.serde.annotation.Serdeable;
import jakarta.inject.Singleton;
import jakarta.transaction.Transactional;
import reactor.core.publisher.Mono;

/**
 * Re-encrypts rows with the current primary key.
 *
 * <p>Run it only when <em>all</em> instances have the new primary key. An instance with the old key
 * would treat new rows as outdated and encrypt them back with the old key.
 */
@Singleton
public class KeyRotationService {

    private final CustomerRepository repository;
    private final FieldCrypto crypto;
    private final MaintenanceWindow maintenance;
    private final int batchSize;

    public KeyRotationService(CustomerRepository repository,
                              FieldCrypto crypto,
                              MaintenanceWindow maintenance,
                              @Value("${rotation.batch-size:500}") int batchSize) {
        this.repository = repository;
        this.crypto = crypto;
        this.maintenance = maintenance;
        this.batchSize = batchSize;
    }

    public Mono<RotationStatus> status() {
        int primary = crypto.primaryKeyId();
        return repository.countByKeyIdNotEqual(primary)
                .map(outdated -> new RotationStatus(primary, outdated));
    }

    /**
     * Works in batches, each in its own transaction, until nothing old is left. It can be interrupted
     * and started again.
     *
     * <p>It decrypts the whole table, trap records included, so it opens a maintenance window for that
     * time. The window also closes on an error and on cancellation.
     */
    public Mono<Long> reencrypt() {
        return Mono.defer(() -> {
            maintenance.enter();
            return Mono.defer(this::reencryptBatch)
                    .repeat()
                    .takeWhile(processed -> processed > 0)
                    .reduce(0L, Long::sum)
                    .doFinally(signal -> maintenance.exit());
        });
    }

    @Transactional
    Mono<Long> reencryptBatch() {
        int primary = crypto.primaryKeyId();
        // Read everything before writing: one connection cannot stream and update at once.
        return repository.findByKeyIdNotEqual(primary, Pageable.from(0, batchSize))
                .map(customer -> customer.withKeyId(primary))
                .collectList()
                .flatMap(batch -> batch.isEmpty()
                        ? Mono.just(0L)
                        : repository.updateAll(batch).count());
    }

    @Serdeable
    public record RotationStatus(int primaryKeyId, long outdatedRows) {
    }
}
