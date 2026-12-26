package demo.secure.detect;

import io.micronaut.context.annotation.Value;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.annotation.ResponseFilter;
import io.micronaut.http.annotation.ServerFilter;
import io.micronaut.http.server.util.HttpClientAddressResolver;
import io.micronaut.web.router.RouteAttributes;

/**
 * Passes every request to the session rhythm sensor, including those that matched no address.
 * The metrics address is skipped: Prometheus scrapes it at a steady pace.
 */
@ServerFilter("/**")
public class SessionRhythmFilter {

    private final SessionRhythmSensor sensor;
    private final HttpClientAddressResolver addresses;
    private final String ignoredPath;

    public SessionRhythmFilter(SessionRhythmSensor sensor, HttpClientAddressResolver addresses,
                               @Value("${detect.rhythm.ignored-path:/prometheus}") String ignoredPath) {
        this.sensor = sensor;
        this.addresses = addresses;
        this.ignoredPath = ignoredPath;
    }

    @ResponseFilter
    public void observe(HttpRequest<?> request, MutableHttpResponse<?> response) {
        try {
            String path = request.getPath();
            if (path.equals(ignoredPath)) {
                return;
            }
            boolean unmatched = response.status() == HttpStatus.NOT_FOUND
                    && RouteAttributes.getRouteMatch(request).isEmpty();
            sensor.observed(String.valueOf(addresses.resolve(request)), request.getMethodName(), path,
                    request.getUri().toString(), unmatched, request.getHeaders().contains("Referer"));
        } catch (RuntimeException e) {
            // A sensor must not break the response for a real user.
        }
    }
}
