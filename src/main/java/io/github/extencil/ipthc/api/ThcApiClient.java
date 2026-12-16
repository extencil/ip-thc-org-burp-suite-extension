package io.github.extencil.ipthc.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.service.LookupQuery;
import io.github.extencil.ipthc.service.LookupRecord;
import io.github.extencil.ipthc.validation.DomainValidator;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Typed HTTP client for IP.THC.ORG JSON REST APIs and CSV Bulk Downloads.
 * Handles all empirically verified upstream quirks:
 * - rDNS JSON returns Content-Type: text/plain (parses JSON regardless of Content-Type)
 * - count_unavailable boolean flag when matching_records is not meaningful
 * - HTTP 406 / 4xx JSON error schema {"status":"error","error":"..."}
 * - Sparse server-side tld/apex_domain fields filled locally via Mozilla PSL
 * - Transient retry (408, 429, 5xx) with exponential backoff + jitter honoring Retry-After
 */
public final class ThcApiClient {

    public static final class ApiException extends IOException {
        private final int statusCode;

        public ApiException(int statusCode, String message) {
            super(message);
            this.statusCode = statusCode;
        }

        public ApiException(int statusCode, String message, Throwable cause) {
            super(message, cause);
            this.statusCode = statusCode;
        }

        public int statusCode() {
            return statusCode;
        }
    }

    public record LookupPageResult(
            List<LookupRecord> records,
            int matchingRecords,
            boolean countUnavailable,
            String nextPageState,
            String comment,
            RateLimitState rateLimitState,
            long elapsedMs
    ) {
    }

    public record BulkCsvResult(
            Path destinationFile,
            long dataRowCount,
            long bytesWritten,
            RateLimitState rateLimitState,
            long elapsedMs
    ) {
    }

    private static final long MIN_BACKOFF_MS = 2_000L;
    private static final long MAX_BACKOFF_MS = 30_000L;

    private final HttpTransport transport;
    private final RateLimiter rateLimiter;
    private final DomainValidator domainValidator;
    private final ExtensionLogger logger;
    private final ObjectMapper mapper;

    public ThcApiClient(
            HttpTransport transport,
            RateLimiter rateLimiter,
            DomainValidator domainValidator,
            ExtensionLogger logger) {
        this.transport = transport;
        this.rateLimiter = rateLimiter;
        this.domainValidator = domainValidator;
        this.logger = logger;
        this.mapper = new ObjectMapper()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    }

    public LookupPageResult lookup(
            LookupQuery query,
            ExtensionSettings settings,
            BooleanSupplier cancelled,
            Consumer<String> statusNotifier) throws IOException, InterruptedException {
        long startNs = System.nanoTime();
        String path = query.mode().jsonPath();
        Object payload = buildRequestPayload(query);
        byte[] jsonBytes = mapper.writeValueAsBytes(payload);

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json");
        headers.put("User-Agent", ExtensionSettings.USER_AGENT);

        HttpTransport.TransportRequest req = new HttpTransport.TransportRequest(
                "POST",
                settings.baseUrl(),
                path,
                headers,
                jsonBytes
        );

        logger.debug("POST " + settings.baseUrl() + path + " body=" + new String(jsonBytes, StandardCharsets.UTF_8));

        HttpTransport.TransportResponse resp = executeWithRetry(req, settings.maxRetries(), cancelled, statusNotifier);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        RateLimitState rlState = RateLimitState.fromHeaders(resp.lowercaseHeaders(), System.currentTimeMillis());
        rateLimiter.recordResponse(rlState);

        String bodyStr = resp.bodyAsUtf8();
        logger.debug(String.format("HTTP %d (content-type=%s, cached=%s, remaining=%s/%d, rate=%s/s, elapsed=%dms) body=%s",
                resp.statusCode(),
                resp.header("content-type"),
                rlState.serverCached(),
                rlState.remainingKnown() ? String.valueOf(rlState.remaining()) : "?",
                rlState.limit(),
                rlState.rate(),
                elapsedMs,
                truncate(bodyStr, 600)));

        if (rlState.recommendedPauseMs() > 0L) {
            logger.warn(String.format("Low upstream quota (remaining=%d); pausing for %.0fs.",
                    rlState.remaining(), rlState.recommendedPauseMs() / 1000.0));
        }

        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw buildApiError(resp.statusCode(), bodyStr);
        }

        return parseLookupResponse(query, bodyStr, rlState, elapsedMs);
    }

    public BulkCsvResult downloadBulkCsv(
            LookupQuery query,
            int csvLimit,
            boolean hideHeader,
            Path destinationFile,
            ExtensionSettings settings,
            BooleanSupplier cancelled,
            Consumer<String> statusNotifier) throws IOException, InterruptedException {
        if (rateLimiter.hasInsufficientTokensForBulkCsv()) {
            throw new ApiException(429, "Insufficient estimated rate-limit tokens for Bulk CSV (requires 3 tokens). Wait a few seconds for refill.");
        }

        long startNs = System.nanoTime();
        String pathAndQuery = buildBulkCsvPath(query, csvLimit, hideHeader);

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Accept", "text/csv, text/plain");
        headers.put("User-Agent", ExtensionSettings.USER_AGENT);

        HttpTransport.TransportRequest req = new HttpTransport.TransportRequest(
                "GET",
                settings.baseUrl(),
                pathAndQuery,
                headers,
                null
        );

        logger.debug("GET " + settings.baseUrl() + pathAndQuery + " (Bulk CSV, cost=3 tokens)");

        HttpTransport.TransportResponse resp = executeWithRetry(req, settings.maxRetries(), cancelled, statusNotifier);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        RateLimitState rlState = RateLimitState.fromHeaders(resp.lowercaseHeaders(), System.currentTimeMillis());
        rateLimiter.recordResponse(rlState);

        logger.debug(String.format("Bulk CSV HTTP %d (content-type=%s, bytes=%d, remaining=%s/%d, elapsed=%dms)",
                resp.statusCode(),
                resp.header("content-type"),
                resp.body().length,
                rlState.remainingKnown() ? String.valueOf(rlState.remaining()) : "?",
                rlState.limit(),
                elapsedMs));

        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw buildApiError(resp.statusCode(), resp.bodyAsUtf8());
        }

        if (destinationFile.getParent() != null) {
            Files.createDirectories(destinationFile.getParent());
        }
        Files.write(destinationFile, resp.body());

        long rowCount = countCsvDataRows(resp.bodyAsUtf8(), hideHeader);
        return new BulkCsvResult(destinationFile, rowCount, resp.body().length, rlState, elapsedMs);
    }

    private HttpTransport.TransportResponse executeWithRetry(
            HttpTransport.TransportRequest request,
            int maxRetries,
            BooleanSupplier cancelled,
            Consumer<String> statusNotifier) throws IOException, InterruptedException {
        IOException lastIoError = null;
        HttpTransport.TransportResponse lastResponse = null;

        for (int attempt = 0; attempt <= maxRetries; attempt++) {
            if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("Cancelled");
            }
            rateLimiter.acquire(cancelled, statusNotifier);

            try {
                lastResponse = transport.send(request);
                lastIoError = null;
                if (!isRetryableStatus(lastResponse.statusCode()) || attempt == maxRetries) {
                    return lastResponse;
                }
            } catch (IOException e) {
                lastIoError = e;
                lastResponse = null;
                if (!isRetryableError(e) || attempt == maxRetries) {
                    throw e;
                }
            }

            int retryAfterSec = parseRetryAfterSeconds(lastResponse);
            if (retryAfterSec > 0) {
                rateLimiter.recordRetryAfterSeconds(retryAfterSec);
            }
            long backoffMs = computeBackoffMs(attempt, retryAfterSec);
            String reason = lastIoError != null
                    ? lastIoError.getMessage()
                    : ("HTTP " + lastResponse.statusCode());
            logger.warn(String.format("Transient API failure (%s); retrying attempt %d/%d after %.1fs",
                    reason, attempt + 1, maxRetries, backoffMs / 1000.0));
            if (statusNotifier != null) {
                statusNotifier.accept(String.format("Retry %d/%d after %s (waiting %.1fs)...",
                        attempt + 1, maxRetries, reason, backoffMs / 1000.0));
            }
            rateLimiter.sleepInterruptibly(backoffMs, cancelled);
        }

        if (lastIoError != null) {
            throw lastIoError;
        }
        return lastResponse;
    }

    private Object buildRequestPayload(LookupQuery query) {
        String pageState = query.pageState() == null ? "" : query.pageState();
        String apex = (query.apexDomainFilter() == null || query.apexDomainFilter().isBlank())
                ? null : query.apexDomainFilter();
        return switch (query.mode()) {
            case RDNS -> new ThcApiModels.ReverseDnsRequest(
                    query.target(),
                    apex,
                    (query.tldFilters() == null || query.tldFilters().isEmpty()) ? null : query.tldFilters(),
                    pageState,
                    query.limit()
            );
            case SUBDOMAINS -> new ThcApiModels.SubdomainRequest(
                    query.target(),
                    pageState,
                    query.limit()
            );
            case CNAME -> new ThcApiModels.CnameRequest(
                    query.target(),
                    apex,
                    pageState,
                    query.limit()
            );
        };
    }

    private String buildBulkCsvPath(LookupQuery query, int csvLimit, boolean hideHeader) {
        StringBuilder sb = new StringBuilder(query.mode().csvDownloadPath()).append('?');
        switch (query.mode()) {
            case RDNS -> {
                sb.append("ip_address=").append(urlEncode(query.target()));
                if (query.apexDomainFilter() != null && !query.apexDomainFilter().isBlank()) {
                    sb.append("&apex_domain=").append(urlEncode(query.apexDomainFilter()));
                }
                if (query.tldFilters() != null) {
                    for (String tld : query.tldFilters()) {
                        sb.append("&tld[]=").append(urlEncode(tld));
                    }
                }
            }
            case SUBDOMAINS -> sb.append("domain=").append(urlEncode(query.target()));
            case CNAME -> {
                sb.append("target_domain=").append(urlEncode(query.target()));
                if (query.apexDomainFilter() != null && !query.apexDomainFilter().isBlank()) {
                    sb.append("&apex_domain=").append(urlEncode(query.apexDomainFilter()));
                }
            }
        }
        sb.append("&limit=").append(csvLimit);
        if (hideHeader) {
            sb.append("&hide_header=true");
        }
        return sb.toString();
    }

    private LookupPageResult parseLookupResponse(
            LookupQuery query,
            String bodyStr,
            RateLimitState rlState,
            long elapsedMs) throws ApiException {
        try {
            return switch (query.mode()) {
                case RDNS -> parseRdns(query, bodyStr, rlState, elapsedMs);
                case SUBDOMAINS -> parseSubdomains(bodyStr, rlState, elapsedMs);
                case CNAME -> parseCnames(bodyStr, rlState, elapsedMs);
            };
        } catch (JsonProcessingException e) {
            throw new ApiException(200, "Failed to parse JSON response from IP.THC.ORG: " + e.getOriginalMessage(), e);
        }
    }

    private LookupPageResult parseRdns(LookupQuery query, String bodyStr, RateLimitState rlState, long elapsedMs)
            throws JsonProcessingException {
        ThcApiModels.ReverseDnsResponse resp = mapper.readValue(bodyStr, ThcApiModels.ReverseDnsResponse.class);
        List<LookupRecord> items = new ArrayList<>();
        Set<String> tldFilterSet = query.tldFilters() == null || query.tldFilters().isEmpty()
                ? Set.of()
                : Set.copyOf(query.tldFilters());

        if (resp.domains() != null) {
            for (ThcApiModels.ReverseDnsDomain d : resp.domains()) {
                String domain = safeTrim(d.domain());
                if (domain.isEmpty()) {
                    continue;
                }
                String apex = safeTrim(d.apexDomain());
                if (apex.isEmpty()) {
                    apex = domainValidator.extractApexFromResultDomain(domain);
                }
                String tld = safeTrim(d.tld()).toLowerCase(Locale.ROOT);
                if (tld.isEmpty()) {
                    tld = domainValidator.extractTldFromResultDomain(domain);
                }
                // Verified live API quirk: server-side tld field is often blank and tld[] filter may leak non-matching TLDs.
                if (!tldFilterSet.isEmpty() && !tldFilterSet.contains(tld)) {
                    continue;
                }
                items.add(new LookupRecord(
                        domain,
                        apex,
                        tld,
                        safeTrim(d.ipAddress()),
                        safeTrim(d.asn()),
                        safeTrim(d.organization()),
                        safeTrim(d.country()),
                        safeTrim(d.city()),
                        safeTrim(d.lastSeenOn())
                ));
            }
        }
        return new LookupPageResult(
                items,
                resp.matchingRecords(),
                resp.countUnavailable(),
                safeTrim(resp.nextPageState()),
                safeTrim(resp.comment()),
                rlState,
                elapsedMs
        );
    }

    private LookupPageResult parseSubdomains(String bodyStr, RateLimitState rlState, long elapsedMs)
            throws JsonProcessingException {
        ThcApiModels.SubdomainResponse resp = mapper.readValue(bodyStr, ThcApiModels.SubdomainResponse.class);
        List<LookupRecord> items = new ArrayList<>();
        if (resp.domains() != null) {
            for (ThcApiModels.SubdomainDomain d : resp.domains()) {
                String domain = safeTrim(d.domain());
                if (domain.isEmpty()) {
                    continue;
                }
                items.add(new LookupRecord(
                        domain,
                        domainValidator.extractApexFromResultDomain(domain),
                        domainValidator.extractTldFromResultDomain(domain),
                        "",
                        "",
                        "",
                        "",
                        "",
                        safeTrim(d.lastSeenOn())
                ));
            }
        }
        return new LookupPageResult(
                items,
                resp.matchingRecords(),
                resp.countUnavailable(),
                safeTrim(resp.nextPageState()),
                safeTrim(resp.comment()),
                rlState,
                elapsedMs
        );
    }

    private LookupPageResult parseCnames(String bodyStr, RateLimitState rlState, long elapsedMs)
            throws JsonProcessingException {
        ThcApiModels.CnameResponse resp = mapper.readValue(bodyStr, ThcApiModels.CnameResponse.class);
        List<LookupRecord> items = new ArrayList<>();
        if (resp.domains() != null) {
            for (String rawDomain : resp.domains()) {
                String domain = safeTrim(rawDomain);
                if (domain.isEmpty()) {
                    continue;
                }
                items.add(new LookupRecord(
                        domain,
                        domainValidator.extractApexFromResultDomain(domain),
                        domainValidator.extractTldFromResultDomain(domain),
                        "",
                        "",
                        "",
                        "",
                        "",
                        ""
                ));
            }
        }
        return new LookupPageResult(
                items,
                resp.matchingRecords(),
                resp.countUnavailable(),
                safeTrim(resp.nextPageState()),
                safeTrim(resp.comment()),
                rlState,
                elapsedMs
        );
    }

    private ApiException buildApiError(int statusCode, String bodyStr) {
        String detail = "";
        if (bodyStr != null && !bodyStr.isBlank()) {
            try {
                ThcApiModels.ApiErrorResponse parsed = mapper.readValue(bodyStr, ThcApiModels.ApiErrorResponse.class);
                if (parsed.error() != null && !parsed.error().isBlank()) {
                    detail = parsed.error().trim();
                }
            } catch (JsonProcessingException ignored) {
                detail = truncate(bodyStr.trim(), 200);
            }
        }
        String msg = detail.isEmpty()
                ? "IP.THC.ORG API error (HTTP " + statusCode + ")"
                : "IP.THC.ORG API error (HTTP " + statusCode + "): " + detail;
        return new ApiException(statusCode, msg);
    }

    private static boolean isRetryableStatus(int code) {
        return code == 408 || code == 429 || code == 500 || code == 502 || code == 503 || code == 504;
    }

    private static boolean isRetryableError(IOException e) {
        String msg = e.getMessage() == null ? "" : e.getMessage().toLowerCase(Locale.ROOT);
        return !(msg.contains("certificate") || msg.contains("ssl") || msg.contains("tls") || msg.contains("pkix"));
    }

    private static int parseRetryAfterSeconds(HttpTransport.TransportResponse resp) {
        if (resp == null) {
            return 0;
        }
        String val = resp.header("retry-after").trim();
        if (val.isEmpty()) {
            return 0;
        }
        try {
            return Math.max(0, Integer.parseInt(val));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static long computeBackoffMs(int attempt, int retryAfterSeconds) {
        long delay = MIN_BACKOFF_MS * (1L << Math.min(attempt, 4));
        if (retryAfterSeconds > 0) {
            delay = Math.max(delay, retryAfterSeconds * 1000L);
        }
        delay = Math.min(delay, MAX_BACKOFF_MS);
        long jitterBound = delay / 5;
        if (jitterBound > 0) {
            long jitter = ThreadLocalRandom.current().nextLong(-jitterBound, jitterBound + 1);
            delay = Math.max(250L, delay + jitter);
        }
        return delay;
    }

    private static long countCsvDataRows(String csv, boolean hideHeader) {
        if (csv == null || csv.isBlank()) {
            return 0L;
        }
        long lines = 0L;
        try (BufferedReader br = new BufferedReader(new StringReader(csv))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (!line.isBlank()) {
                    lines++;
                }
            }
        } catch (IOException ignored) {
            return 0L;
        }
        if (!hideHeader && lines > 0) {
            lines--;
        }
        return lines;
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }
}
