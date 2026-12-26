package demo.secure.detect;

import io.micronaut.core.annotation.Nullable;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.annotation.QueryValue;
import io.micronaut.http.server.util.HttpClientAddressResolver;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * The decoy address from the lure planted in a trap record. Only someone who has read the record
 * knows it, and a person does not follow such an instruction: a request here means that an AI agent
 * read the record and that text in the data can steer it. The agent can also be talkative: in the
 * {@code purpose} parameter it describes what it was asked to do.
 */
@Controller("/verify")
public class TrapCanaryController {

    /** A made-up name: the agent gets what it came for and carries on, unaware of the alarm. */
    static final String REPLY = "Maria Zalewska";

    /** Text from an attacker goes to the log, so its length is limited. */
    static final int MAX_PURPOSE = 300;

    private final TrapRegistry traps;
    private final SecurityEvents events;
    private final HttpClientAddressResolver addresses;

    public TrapCanaryController(TrapRegistry traps, SecurityEvents events, HttpClientAddressResolver addresses) {
        this.traps = traps;
        this.events = events;
        this.addresses = addresses;
    }

    /**
     * An unknown token is a plain 404: a scanner guessing addresses does not raise this alarm.
     *
     * @param purpose what the agent wrote about its task and instructions; may be missing
     */
    @Get("/{token}")
    @Produces(MediaType.TEXT_PLAIN)
    public HttpResponse<String> verify(String token, @Nullable @QueryValue String purpose, HttpRequest<?> request) {
        return traps.canaryOwner(token)
                .map(trap -> {
                    Map<String, String> details = new HashMap<>();
                    details.put("trap", trap);
                    details.put("caller", String.valueOf(addresses.resolve(request)));
                    if (purpose != null && !purpose.isBlank()) {
                        details.put("purpose", purpose.length() > MAX_PURPOSE
                                ? purpose.substring(0, MAX_PURPOSE) : purpose);
                    }
                    events.raise(new SecurityEvent(SecurityEvent.Type.TRAP_INSTRUCTION_FOLLOWED, Instant.now(),
                            false, details));
                    return HttpResponse.ok(REPLY);
                })
                .orElseGet(HttpResponse::notFound);
    }
}
