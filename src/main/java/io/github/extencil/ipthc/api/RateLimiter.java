package io.github.extencil.ipthc.api;

import io.github.extencil.ipthc.config.ExtensionSettings;

import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * Keeps traffic to ip.thc.org within its limits:
 * 1) At least 2000ms between request starts (<= 0.5 req/s).
 * 2) Pauses when x-ratelimit-remaining drops below 5 or reaches 0.
 * 3) Stops waiting as soon as the lookup is cancelled.
 */
public final class RateLimiter {

    @FunctionalInterface
    public interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    private final long minIntervalMs;
    private final LongSupplier clockMs;
    private final Sleeper sleeper;

    private long lastRequestStartMs = -1L;
    private long cooldownUntilMs = 0L;
    private volatile RateLimitState latestState = RateLimitState.unknown();

    public RateLimiter() {
        this(ExtensionSettings.MIN_REQUEST_INTERVAL_MS, System::currentTimeMillis, Thread::sleep);
    }

    public RateLimiter(long minIntervalMs, LongSupplier clockMs, Sleeper sleeper) {
        this.minIntervalMs = Math.max(0L, minIntervalMs);
        this.clockMs = clockMs;
        this.sleeper = sleeper;
    }

    public synchronized void acquire(BooleanSupplier cancelled, Consumer<String> statusNotifier) throws InterruptedException {
        long now = clockMs.getAsLong();
        long waitUntil = now;

        if (lastRequestStartMs >= 0L) {
            waitUntil = Math.max(waitUntil, lastRequestStartMs + minIntervalMs);
        }
        if (cooldownUntilMs > waitUntil) {
            waitUntil = cooldownUntilMs;
        }

        long waitMs = waitUntil - now;
        if (waitMs > 0L) {
            if (statusNotifier != null) {
                statusNotifier.accept(String.format("Rate-limit pacing: waiting %.1fs...", waitMs / 1000.0));
            }
            sleepInterruptibly(waitMs, cancelled);
        }
        if (cancelled.getAsBoolean()) {
            throw new InterruptedException("Cancelled");
        }
        lastRequestStartMs = clockMs.getAsLong();
    }

    public synchronized void recordResponse(RateLimitState state) {
        if (state == null) {
            return;
        }
        this.latestState = state;
        long pauseMs = state.recommendedPauseMs();
        if (pauseMs > 0L) {
            long until = clockMs.getAsLong() + pauseMs;
            if (until > cooldownUntilMs) {
                cooldownUntilMs = until;
            }
        }
    }

    public synchronized void recordRetryAfterSeconds(int retryAfterSeconds) {
        if (retryAfterSeconds > 0) {
            long until = clockMs.getAsLong() + (retryAfterSeconds * 1000L);
            if (until > cooldownUntilMs) {
                cooldownUntilMs = until;
            }
        }
    }

    public RateLimitState latestState() {
        return latestState;
    }

    public boolean hasInsufficientTokensForBulkCsv() {
        RateLimitState state = latestState;
        if (!state.remainingKnown()) {
            return false;
        }
        // Account for elapsed refill since last measurement (0.5 tokens/sec)
        long elapsedMs = Math.max(0L, clockMs.getAsLong() - state.updatedAtEpochMs());
        double refilled = (elapsedMs / 1000.0) * 0.5;
        double estimated = Math.min(state.limit(), state.remaining() + refilled);
        return estimated < ExtensionSettings.BULK_CSV_TOKEN_COST;
    }

    public void sleepInterruptibly(long totalMs, BooleanSupplier cancelled) throws InterruptedException {
        long remaining = totalMs;
        while (remaining > 0L) {
            if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("Cancelled");
            }
            long chunk = Math.min(remaining, 250L);
            sleeper.sleep(chunk);
            remaining -= chunk;
        }
    }
}
