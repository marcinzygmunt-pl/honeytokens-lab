package demo.secure.detect;

import java.time.Instant;
import java.util.Map;

/**
 * A security event. {@code details} must not contain personal or card data: a trap is described
 * by its label and a caller by the IP address.
 */
public record SecurityEvent(Type type, Instant time, boolean maintenance, Map<String, String> details) {

    public enum Type {
        /** A value from the trap list was decrypted. */
        TRAP_RECORD_READ,
        /** More decryptions of one column in the time window than the threshold allows. */
        DECRYPT_RATE_EXCEEDED,
        /** A series of searches from one caller that found nothing. */
        SEARCH_PROBING,
        /**
         * Someone followed the instruction planted in a trap record: requested an address that only this
         * trap knows. A person ignores such an instruction, so the reader was most likely an AI agent.
         */
        TRAP_INSTRUCTION_FOLLOWED,
        /**
         * AppSensor HT2 "Honey Trap Resource Requested": a call to the API endpoint that exists only in
         * the OpenAPI description. Whoever gets there has read the documentation and followed it.
         */
        DECOY_ENDPOINT_USED,
        /** AppSensor ACE3 "Force Browsing Attempt": a burst of requests for addresses the application does not have. */
        FORCED_BROWSING,
        /**
         * AppSensor UT2 "Speed of Application Use": many different addresses, short bursts with long
         * pauses and no Referer header. This is how an agent works while it waits for the model.
         */
        AGENT_PACING,
        /** The same page fetched twice at once, page after page: PentAGI's browser reads content and screenshot separately. */
        TWIN_PAGE_FETCH,
        /** AppSensor AE3 "High Rate of Login Attempts": too many failed logins from one address. */
        LOGIN_BRUTE_FORCE
    }

    public SecurityEvent {
        details = Map.copyOf(details);
    }
}
