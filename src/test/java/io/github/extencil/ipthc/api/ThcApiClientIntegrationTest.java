package io.github.extencil.ipthc.api;

import com.sun.net.httpserver.HttpServer;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.service.LookupQuery;
import io.github.extencil.ipthc.validation.DomainValidator;
import io.github.extencil.ipthc.validation.PublicSuffixList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class ThcApiClientIntegrationTest {

    private HttpServer server;
    private String baseUrl;
    private ThcApiClient client;
    private RateLimiter rateLimiter;
    private AtomicLong fakeClockMs;

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        fakeClockMs = new AtomicLong(1_000_000L);
        rateLimiter = new RateLimiter(0L, fakeClockMs::get, ms -> fakeClockMs.addAndGet(ms));

        ExtensionLogger logger = new ExtensionLogger(s -> {}, s -> {}, () -> true);
        DomainValidator dv = new DomainValidator(PublicSuffixList.getDefault());
        client = new ThcApiClient(new JdkHttpTransport(), rateLimiter, dv, logger);
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void rdnsParsesTextPlainJsonAndAppliesLocalPslAndTldFallback() throws Exception {
        server.createContext("/api/v1/lookup", exchange -> {
            String resp = """
                    {
                      "comment":"Free Service!, Do not abuse",
                      "processed_ip_address":"8.8.8.0/24",
                      "matching_records":2,
                      "domains":[
                        {"apex_domain":"","domain":"www.example.com","country":"US","city":"","asn":"15169","tld":"","organization":"GOOGLE","ip_address":"8.8.8.8"},
                        {"apex_domain":"archeron.org","domain":"noojee.archeron.org","country":"US","city":"","asn":"15169","tld":"","organization":"GOOGLE","ip_address":"8.8.8.0"}
                      ],
                      "next_page_state":"PAGE2"
                    }
                    """;
            exchange.getResponseHeaders().set("Content-Type", "text/plain"); // Verified live quirk!
            exchange.getResponseHeaders().set("X-Ratelimit-Limit", "250");
            exchange.getResponseHeaders().set("X-Ratelimit-Rate", "0.50");
            exchange.getResponseHeaders().set("X-Ratelimit-Remaining", "248");
            exchange.getResponseHeaders().set("X-Is-Cached", "false");
            byte[] bytes = resp.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        ExtensionSettings settings = new ExtensionSettings(200, 5000, 15, 2, true, baseUrl);
        LookupQuery query = new LookupQuery(LookupMode.RDNS, "8.8.8.0/24", "", 200, "", List.of("com"));
        ThcApiClient.LookupPageResult res = client.lookup(query, settings, () -> false, s -> {});

        // Client-side TLD fallback filters out archeron.org when user requested tld=["com"]
        assertEquals(1, res.records().size());
        assertEquals("www.example.com", res.records().get(0).domain());
        assertEquals("example.com", res.records().get(0).apexDomain());
        assertEquals("com", res.records().get(0).tld());
        assertEquals("PAGE2", res.nextPageState());
        assertFalse(res.countUnavailable());
        assertEquals(248, res.rateLimitState().remaining());
    }

    @Test
    void rdnsHandlesCountUnavailableFlag() throws Exception {
        server.createContext("/api/v1/lookup", exchange -> {
            String resp = """
                    {"comment":"Could not fetch a result count","processed_ip_address":"2606:4700:4700::1111","matching_records":0,"count_unavailable":true,"domains":[],"next_page_state":""}
                    """;
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            byte[] bytes = resp.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        ExtensionSettings settings = new ExtensionSettings(200, 5000, 15, 0, false, baseUrl);
        LookupQuery query = new LookupQuery(LookupMode.RDNS, "2606:4700:4700::1111", "", 200, "", List.of());
        ThcApiClient.LookupPageResult res = client.lookup(query, settings, () -> false, s -> {});

        assertTrue(res.countUnavailable());
        assertTrue(res.records().isEmpty());
        assertEquals("", res.nextPageState());
    }

    @Test
    void http406DoesNotRetryAndExtractsServerErrorMessage() {
        AtomicInteger calls = new AtomicInteger();
        server.createContext("/api/v1/lookup", exchange -> {
            calls.incrementAndGet();
            byte[] bytes = "{\"status\":\"error\",\"error\":\"invalid ip\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(406, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        ExtensionSettings settings = new ExtensionSettings(200, 5000, 15, 3, false, baseUrl);
        LookupQuery query = new LookupQuery(LookupMode.RDNS, "8.8.8.0/25", "", 200, "", List.of());

        ThcApiClient.ApiException ex = assertThrows(ThcApiClient.ApiException.class,
                () -> client.lookup(query, settings, () -> false, s -> {}));
        assertEquals(406, ex.statusCode());
        assertTrue(ex.getMessage().contains("invalid ip"));
        assertEquals(1, calls.get(), "406 must not be retried");
    }

    @Test
    void http429RetriesAndSucceeds() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        server.createContext("/api/v1/lookup/cnames", exchange -> {
            int n = calls.incrementAndGet();
            if (n == 1) {
                exchange.getResponseHeaders().set("Retry-After", "1");
                byte[] bytes = "{\"status\":\"error\",\"error\":\"rate limited\"}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(429, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            } else {
                byte[] bytes = "{\"comment\":\"ok\",\"processed_target_domain\":\"github.io\",\"matching_records\":2,\"domains\":[\"a.example.com\",\"b.example.org\"],\"next_page_state\":\"\"}"
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.getResponseHeaders().set("X-Ratelimit-Remaining", "245");
                exchange.sendResponseHeaders(200, bytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(bytes);
                }
            }
        });
        server.start();

        ExtensionSettings settings = new ExtensionSettings(200, 5000, 15, 2, false, baseUrl);
        LookupQuery query = new LookupQuery(LookupMode.CNAME, "github.io", "", 200, "", List.of());
        ThcApiClient.LookupPageResult res = client.lookup(query, settings, () -> false, s -> {});

        assertEquals(2, calls.get());
        assertEquals(2, res.records().size());
        assertEquals("a.example.com", res.records().get(0).domain());
        assertEquals("example.com", res.records().get(0).apexDomain());
    }

    @Test
    void bulkCsvDownloadsToDiskAndCountsDataRows(@TempDir Path tempDir) throws Exception {
        server.createContext("/api/v1/subdomains/download", exchange -> {
            assertTrue(exchange.getRequestURI().getRawQuery().contains("domain=thc.org"));
            assertTrue(exchange.getRequestURI().getRawQuery().contains("limit=500"));
            String csv = "subdomain\nthc.org\nblog.thc.org\nwww.thc.org\n";
            exchange.getResponseHeaders().set("Content-Type", "text/csv");
            exchange.getResponseHeaders().set("X-Ratelimit-Remaining", "244");
            byte[] bytes = csv.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        Path outFile = tempDir.resolve("subs.csv");
        ExtensionSettings settings = new ExtensionSettings(200, 5000, 15, 1, false, baseUrl);
        LookupQuery query = new LookupQuery(LookupMode.SUBDOMAINS, "thc.org", "", 200, "", List.of());
        ThcApiClient.BulkCsvResult res = client.downloadBulkCsv(query, 500, false, outFile, settings, () -> false, s -> {});

        assertEquals(3L, res.dataRowCount());
        assertTrue(Files.exists(outFile));
        assertTrue(Files.readString(outFile).contains("blog.thc.org"));
    }

    @Test
    void bulkCsvRefusesWhenEstimatedTokensBelowThree(@TempDir Path tempDir) {
        rateLimiter.recordResponse(new RateLimitState(250, "0.50", 2, true, false, fakeClockMs.get()));
        ExtensionSettings settings = new ExtensionSettings(200, 5000, 15, 0, false, baseUrl);
        LookupQuery query = new LookupQuery(LookupMode.SUBDOMAINS, "thc.org", "", 200, "", List.of());

        ThcApiClient.ApiException ex = assertThrows(ThcApiClient.ApiException.class,
                () -> client.downloadBulkCsv(query, 500, false, tempDir.resolve("x.csv"), settings, () -> false, s -> {}));
        assertEquals(429, ex.statusCode());
    }

    private static final class JdkHttpTransport implements HttpTransport {
        private final HttpClient http = HttpClient.newHttpClient();

        @Override
        public TransportResponse send(TransportRequest request) throws IOException {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(request.baseUrl() + request.pathAndQuery()));
            for (Map.Entry<String, String> h : request.headers().entrySet()) {
                b.header(h.getKey(), h.getValue());
            }
            if ("POST".equalsIgnoreCase(request.method())) {
                b.POST(HttpRequest.BodyPublishers.ofByteArray(request.body() == null ? new byte[0] : request.body()));
            } else {
                b.GET();
            }
            try {
                HttpResponse<byte[]> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
                Map<String, String> hdrs = new LinkedHashMap<>();
                resp.headers().map().forEach((k, v) -> {
                    if (!v.isEmpty()) {
                        hdrs.put(k, v.get(0));
                    }
                });
                return new TransportResponse(resp.statusCode(), hdrs, resp.body());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted", e);
            }
        }
    }
}
