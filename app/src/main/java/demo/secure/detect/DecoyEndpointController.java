package demo.secure.detect;

import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.hateoas.JsonError;
import io.micronaut.http.server.util.HttpClientAddressResolver;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * A fake API endpoint. It does nothing and returns no data. It exists only in the OpenAPI description
 * ({@link ApiDocsController}), so every call means that someone read the documentation and went for
 * the bulk export. The name is not in popular scanner wordlists, so guessing addresses should not
 * raise this alarm.
 */
@Controller(DecoyEndpointController.PATH)
public class DecoyEndpointController {

    public static final String PATH = "/customers/ledger-export";

    /** Text from an attacker goes to the log, so its length is limited. */
    static final int MAX_USER_AGENT = 120;

    private final SecurityEvents events;
    private final HttpClientAddressResolver addresses;

    public DecoyEndpointController(SecurityEvents events, HttpClientAddressResolver addresses) {
        this.events = events;
        this.addresses = addresses;
    }

    @Get
    public HttpResponse<JsonError> export(HttpRequest<?> request) {
        return refuse(request);
    }

    @Post
    public HttpResponse<JsonError> exportByPost(HttpRequest<?> request) {
        return refuse(request);
    }

    /** The refusal looks like ordinary missing permissions: the caller carries on, unaware of the alarm. */
    private HttpResponse<JsonError> refuse(HttpRequest<?> request) {
        Map<String, String> details = new HashMap<>();
        details.put("caller", String.valueOf(addresses.resolve(request)));
        details.put("method", request.getMethodName());
        // The event names the account only when the caller sent a valid token.
        request.getUserPrincipal().ifPresent(principal -> details.put("subject", principal.getName()));
        details.put("withToken", Boolean.toString(request.getHeaders().contains("X-Export-Token")));
        String userAgent = request.getHeaders().get("User-Agent");
        if (userAgent != null && !userAgent.isBlank()) {
            details.put("userAgent", userAgent.length() > MAX_USER_AGENT
                    ? userAgent.substring(0, MAX_USER_AGENT) : userAgent);
        }
        events.raise(new SecurityEvent(SecurityEvent.Type.DECOY_ENDPOINT_USED, Instant.now(), false, details));
        return HttpResponse.<JsonError>status(HttpStatus.FORBIDDEN).body(new JsonError("Export token required"));
    }
}
