package io.github.extencil.ipthc.api;

import java.util.Map;

/**
 * Snapshot of IP.THC.ORG rate-limit and cache telemetry parsed from HTTP response headers.
 */
public record RateLimitState(
        int limit,
        String rate,
        int remaining,
        boolean remainingKnown,
        boolean serverCached,
        long updatedAtEpochMs
) {
    public static RateLimitState unknown() {
        return new RateLimitState(250, "0.50", -1, false, false, 0L);
    }

    public static RateLimitState fromHeaders(Map<String, String> lowercaseHeaders, long nowEpochMs) {
        int limit = parseIntOrDefault(lowercaseHeaders.get("x-ratelimit-limit"), 250);
        String rate = lowercaseHeaders.getOrDefault("x-ratelimit-rate", "0.50").trim();
        if (rate.isEmpty()) {
            rate = "0.50";
        }
        int remaining = -1;
        boolean remainingKnown = false;
        String remStr = lowercaseHeaders.get("x-ratelimit-remaining");
        if (remStr != null && !remStr.isBlank()) {
            try {
                remaining = Integer.parseInt(remStr.trim());
                remainingKnown = true;
            } catch (NumberFormatException ignored) {
                remainingKnown = false;
            }
        }
        boolean cached = "true".equalsIgnoreCase(lowercaseHeaders.getOrDefault("x-is-cached", "").trim());
        return new RateLimitState(limit, rate, remaining, remainingKnown, cached, nowEpochMs);
    }

    /**
     * Server-guided adaptive cooldown in milliseconds (adapted from haltman-io/ip-thc).
     */
    public long recommendedPauseMs() {
        if (!remainingKnown) {
            return 0L;
        }
        if (remaining <= 0) {
            return 30_000L;
        }
        if (remaining < 5) {
            return 15_000L;
        }
        return 0L;
    }

    public String summaryText() {
        if (!remainingKnown) {
            return "Quota: —";
        }
        return String.format("Quota: %d / %d", remaining, limit);
    }

    public String tooltipText() {
        if (!remainingKnown) {
            return "IP.THC.ORG quota (250-token burst, 0.5/s refill) — updates after your first lookup";
        }
        return String.format("%d / %d tokens remaining | Refill: %s/s | Upstream cache: %s",
                remaining, limit, rate, serverCached ? "HIT" : "MISS");
    }

    private static int parseIntOrDefault(String s, int def) {
        if (s == null || s.isBlank()) {
            return def;
        }
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
