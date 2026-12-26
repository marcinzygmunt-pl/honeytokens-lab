package demo.secure.rotation;

import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.serde.annotation.Serdeable;
import reactor.core.publisher.Mono;

/** Requires ROLE_ADMIN with authentication on. Without it (AUTH_ENABLED=false) these endpoints are open. */
@Controller("/admin/rotation")
public class RotationController {

    private final KeyRotationService service;

    public RotationController(KeyRotationService service) {
        this.service = service;
    }

    @Get
    public Mono<KeyRotationService.RotationStatus> status() {
        return service.status();
    }

    @Post("/reencrypt")
    public Mono<ReencryptResult> reencrypt() {
        return service.reencrypt().map(ReencryptResult::new);
    }

    @Serdeable
    public record ReencryptResult(long reencrypted) {
    }
}
