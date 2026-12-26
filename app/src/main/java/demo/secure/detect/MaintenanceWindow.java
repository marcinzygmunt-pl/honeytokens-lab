package demo.secure.detect;

import jakarta.inject.Singleton;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * The "key rotation in progress" flag. While it is up, the decryption sensors write events with
 * {@code maintenance: true} instead of raising an alarm.
 *
 * <p>A deliberate gap: the flag covers the whole process, so a bulk read made during a rotation
 * looks like the rotation.
 */
@Singleton
public class MaintenanceWindow {

    private final AtomicInteger open = new AtomicInteger();

    public void enter() {
        open.incrementAndGet();
    }

    public void exit() {
        open.decrementAndGet();
    }

    public boolean active() {
        return open.get() > 0;
    }
}
