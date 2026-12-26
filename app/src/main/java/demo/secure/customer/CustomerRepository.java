package demo.secure.customer;

import io.micronaut.data.model.Pageable;
import io.micronaut.data.model.query.builder.sql.Dialect;
import io.micronaut.data.r2dbc.annotation.R2dbcRepository;
import io.micronaut.data.repository.reactive.ReactorCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

@R2dbcRepository(dialect = Dialect.POSTGRES)
public interface CustomerRepository extends ReactorCrudRepository<Customer, Long> {

    Mono<Customer> findByCardNumberBidx(byte[] cardNumberBidx);

    Mono<Boolean> existsByCardNumberBidx(byte[] cardNumberBidx);

    Flux<Customer> findByEmailBidx(byte[] emailBidx);

    /** A batch of rows encrypted with a key other than the given one. */
    Flux<Customer> findByKeyIdNotEqual(int keyId, Pageable pageable);

    Mono<Long> countByKeyIdNotEqual(int keyId);
}
