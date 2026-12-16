package io.github.extencil.ipthc.config;

import java.net.URI;
import java.util.Locale;

/**
 * Immutable snapshot of extension settings. Limits are clamped on construction.
 */
public record ExtensionSettings(
        int pageLimit,
        int bulkCsvLimit,
        int cacheTtlMinutes,
        int maxRetries,
        boolean debugLogging,
        String baseUrl
) {
    public static final String EXTENSION_NAME = "Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG";
    public static final String EXTENSION_VERSION = "1.0.0";
    public static final String DEFAULT_BASE_URL = "https://ip.thc.org";
    public static final String USER_AGENT = "BurpSuite-IP-THC-Extension/" + EXTENSION_VERSION;

    // Fixed limits; callers cannot raise these
    public static final int MIN_PAGE_LIMIT = 1;
    public static final int MAX_PAGE_LIMIT = 200;
    public static final int DEFAULT_PAGE_LIMIT = 200;

    public static final int MIN_BULK_CSV_LIMIT = 1;
    public static final int MAX_BULK_CSV_LIMIT = 50_000;
    public static final int DEFAULT_BULK_CSV_LIMIT = 5_000;

    public static final int MIN_CACHE_TTL_MINUTES = 0;
    public static final int MAX_CACHE_TTL_MINUTES = 60;
    public static final int DEFAULT_CACHE_TTL_MINUTES = 15;

    public static final int MIN_RETRIES = 0;
    public static final int MAX_RETRIES = 3;
    public static final int DEFAULT_RETRIES = 2;

    public static final int MAX_BATCH_TARGETS = 25;
    public static final long MIN_REQUEST_INTERVAL_MS = 2_000L; // <= 0.5 req/s sustained
    public static final int MAX_CACHE_ENTRIES = 200;
    public static final int MAX_HISTORY_RUNS = 50;
    public static final int MAX_HISTORY_ROWS = 10_000;
    public static final int BULK_CSV_TOKEN_COST = 3;

    public ExtensionSettings {
        pageLimit = clamp(pageLimit, MIN_PAGE_LIMIT, MAX_PAGE_LIMIT);
        bulkCsvLimit = clamp(bulkCsvLimit, MIN_BULK_CSV_LIMIT, MAX_BULK_CSV_LIMIT);
        cacheTtlMinutes = clamp(cacheTtlMinutes, MIN_CACHE_TTL_MINUTES, MAX_CACHE_TTL_MINUTES);
        maxRetries = clamp(maxRetries, MIN_RETRIES, MAX_RETRIES);
        baseUrl = sanitizeBaseUrl(baseUrl);
    }

    public static ExtensionSettings defaults() {
        return new ExtensionSettings(
                DEFAULT_PAGE_LIMIT,
                DEFAULT_BULK_CSV_LIMIT,
                DEFAULT_CACHE_TTL_MINUTES,
                DEFAULT_RETRIES,
                false,
                DEFAULT_BASE_URL
        );
    }

    public static String sanitizeBaseUrl(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_BASE_URL;
        }
        String trimmed = raw.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        try {
            URI uri = URI.create(trimmed);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            if (host.isEmpty()) {
                return DEFAULT_BASE_URL;
            }
            if (scheme.equals("https")) {
                return trimmed;
            }
            if (scheme.equals("http") && (host.equals("127.0.0.1") || host.equals("localhost") || host.equals("::1"))) {
                return trimmed;
            }
        } catch (IllegalArgumentException ignored) {
            return DEFAULT_BASE_URL;
        }
        return DEFAULT_BASE_URL;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}
