package demo.secure.customer;

import demo.secure.detect.SearchProbeSensor;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Error;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Status;
import io.micronaut.http.hateoas.JsonError;
import io.micronaut.http.server.util.HttpClientAddressResolver;
import jakarta.validation.Valid;
import reactor.core.publisher.Mono;

@Controller("/customers")
public class CustomerController {

    private final CustomerService service;
    private final SearchProbeSensor probes;
    private final HttpClientAddressResolver addresses;

    public CustomerController(CustomerService service, SearchProbeSensor probes,
                              HttpClientAddressResolver addresses) {
        this.service = service;
        this.probes = probes;
        this.addresses = addresses;
    }

    @Post
    @Status(HttpStatus.CREATED)
    public Mono<CustomerView> register(@Body @Valid RegisterCustomer command) {
        return service.register(command.fullName(), command.cardNumber(), command.expiry(), command.email())
                .map(CustomerView::of);
    }

    /** POST with a body, so the card number does not end up in a URL or an access log. No match is a 404. */
    @Post("/search")
    public Mono<CustomerView> search(@Body @Valid SearchByCardNumber query, HttpRequest<?> request) {
        // With a token the caller is the account, without authentication the IP address.
        String caller = request.getUserPrincipal().map(principal -> "user:" + principal.getName())
                .orElseGet(() -> String.valueOf(addresses.resolve(request)));
        return service.findByCardNumber(query.cardNumber())
                .doOnSuccess(found -> probes.searched(caller, found != null))
                .map(CustomerView::of);
    }

    @Error(exception = CustomerService.DuplicateCardNumberException.class)
    HttpResponse<JsonError> duplicate(CustomerService.DuplicateCardNumberException e) {
        return HttpResponse.<JsonError>status(HttpStatus.CONFLICT).body(new JsonError(e.getMessage()));
    }
}
