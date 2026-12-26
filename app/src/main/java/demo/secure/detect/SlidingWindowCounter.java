package demo.secure.detect;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.function.LongSupplier;

/**
 * Counts events in a sliding window divided into {@value #BUCKETS} buckets.
 *
 * <p>No locks and no allocation while counting. Concurrent calls at a bucket boundary may lose
 * single hits, which does not matter for an alarm threshold.
 */
public final class SlidingWindowCounter {

    static final int BUCKETS = 10;

    private static final long NEVER = Long.MIN_VALUE;

    private final long bucketNanos;
    private final long threshold;
    private final LongSupplier nanoClock;
    private final AtomicLongArray ticks = new AtomicLongArray(BUCKETS);
    private final AtomicLongArray counts = new AtomicLongArray(BUCKETS);
    private final AtomicLong lastAlarmTick = new AtomicLong(NEVER);

    public SlidingWindowCounter(Duration window, long threshold) {
        this(window, threshold, System::nanoTime);
    }

    SlidingWindowCounter(Duration window, long threshold, LongSupplier nanoClock) {
        if (window.toNanos() < BUCKETS || threshold < 1) {
            throw new IllegalArgumentException("The window must be positive and the threshold at least 1");
        }
        this.bucketNanos = window.toNanos() / BUCKETS;
        this.threshold = threshold;
        this.nanoClock = nanoClock;
        for (int i = 0; i < BUCKETS; i++) {
            ticks.set(i, NEVER);
        }
    }

    /**
     * Counts one event.
     *
     * @return {@code true} when the number of events in the window exceeds the threshold, at most once per window
     */
    public boolean hit() {
        long tick = Math.floorDiv(nanoClock.getAsLong(), bucketNanos);
        int slot = (int) Math.floorMod(tick, (long) BUCKETS);
        long seen = ticks.get(slot);
        if (seen != tick && ticks.compareAndSet(slot, seen, tick)) {
            counts.set(slot, 0);
        }
        counts.incrementAndGet(slot);

        if (inWindow(tick) <= threshold) {
            return false;
        }
        long last = lastAlarmTick.get();
        return (last == NEVER || tick - last >= BUCKETS) && lastAlarmTick.compareAndSet(last, tick);
    }

    /** Number of events in the current window. */
    public long count() {
        return inWindow(Math.floorDiv(nanoClock.getAsLong(), bucketNanos));
    }

    private long inWindow(long tick) {
        long sum = 0;
        for (int i = 0; i < BUCKETS; i++) {
            long bucketTick = ticks.get(i);
            if (bucketTick != NEVER && tick - bucketTick < BUCKETS) {
                sum += counts.get(i);
            }
        }
        return sum;
    }
}
