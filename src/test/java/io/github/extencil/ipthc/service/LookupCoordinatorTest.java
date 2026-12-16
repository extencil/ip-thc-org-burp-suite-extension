package io.github.extencil.ipthc.service;

import io.github.extencil.ipthc.api.HttpTransport;
import io.github.extencil.ipthc.api.LookupMode;
import io.github.extencil.ipthc.api.RateLimitState;
import io.github.extencil.ipthc.api.RateLimiter;
import io.github.extencil.ipthc.api.ThcApiClient;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.validation.DomainValidator;
import io.github.extencil.ipthc.validation.PublicSuffixList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class LookupCoordinatorTest {

    private LookupCoordinator coordinator;
    private AtomicInteger transportCalls;
    private HistoryRepository historyRepository;

    @BeforeEach
    void setUp() {
        transportCalls = new AtomicInteger();
        HttpTransport stubTransport = req -> {
            int n = transportCalls.incrementAndGet();
            String body = new String(req.body(), StandardCharsets.UTF_8);
            String json;
            if (body.contains("\"page_state\":\"P2\"")) {
                json = """
                        {"comment":"ok","processed_domain":"thc.org","matching_records":3,"domains":[{"domain":"mail.thc.org","last_seen_on":"2026-12-16"}],"next_page_state":""}
                        """;
            } else {
                json = """
                        {"comment":"ok","processed_domain":"thc.org","matching_records":3,"domains":[{"domain":"thc.org","last_seen_on":"2026-12-16"},{"domain":"blog.thc.org","last_seen_on":"2026-12-15"}],"next_page_state":"P2"}
                        """;
            }
            Map<String, String> hdrs = Map.of(
                    "content-type", "application/json",
                    "x-ratelimit-limit", "250",
                    "x-ratelimit-rate", "0.50",
                    "x-ratelimit-remaining", String.valueOf(250 - n),
                    "x-is-cached", "false"
            );
            return new HttpTransport.TransportResponse(200, hdrs, json.getBytes(StandardCharsets.UTF_8));
        };

        ExtensionLogger logger = new ExtensionLogger(s -> {}, s -> {}, () -> false);
        RateLimiter limiter = new RateLimiter(0L, System::currentTimeMillis, ms -> {});
        ThcApiClient client = new ThcApiClient(stubTransport, limiter, new DomainValidator(PublicSuffixList.getDefault()), logger);
        SessionCache cache = new SessionCache();
        Map<String, String> store = new HashMap<>();
        historyRepository = new HistoryRepository(new HistoryRepository.StringStore() {
            @Override
            public String get(String key) {
                return store.get(key);
            }

            @Override
            public void set(String key, String value) {
                store.put(key, value);
            }

            @Override
            public void delete(String key) {
                store.remove(key);
            }
        }, 50, 10_000, logger);

        coordinator = new LookupCoordinator(client, cache, historyRepository, limiter, ExtensionSettings::defaults, logger);
    }

    @AfterEach
    void tearDown() {
        coordinator.shutdown();
    }

    @Test
    void singleLookupCachesSupportsForceRefreshAndLoadsNextPage() throws Exception {
        LookupQuery q = new LookupQuery(LookupMode.SUBDOMAINS, "thc.org", "", 200, "", List.of());

        // 1. Fresh lookup -> hits transport
        LookupRun first = runSingle(q, false);
        assertNotNull(first);
        assertEquals(2, first.getRecords().size());
        assertTrue(first.hasNextPage());
        assertFalse(first.isFromLocalCache());
        assertEquals(1, transportCalls.get());

        // 2. Identical lookup -> served from local session cache (0 extra transport calls)
        LookupRun cached = runSingle(q, false);
        assertTrue(cached.isFromLocalCache());
        assertEquals(1, transportCalls.get());

        // 3. Force Refresh -> hits transport again
        LookupRun refreshed = runSingle(q, true);
        assertFalse(refreshed.isFromLocalCache());
        assertEquals(2, transportCalls.get());

        // 4. Load Next Page -> appends page 2 cleanly
        LookupRun paginated = runNextPage(refreshed);
        assertEquals(3, paginated.getRecords().size());
        assertEquals(2, paginated.getPagesLoaded());
        assertFalse(paginated.hasNextPage());
        assertEquals(3, transportCalls.get());
    }

    @Test
    void batchRejectsMoreThanMaxBatchTargets() {
        List<String> tooMany = new ArrayList<>();
        for (int i = 0; i < ExtensionSettings.MAX_BATCH_TARGETS + 1; i++) {
            tooMany.add("t" + i + ".example.com");
        }
        AtomicReference<String> error = new AtomicReference<>();
        boolean accepted = coordinator.submitBatchLookup(LookupMode.SUBDOMAINS, tooMany, "", List.of(), false, new NoopCallbacks() {
            @Override
            public void onError(String message) {
                error.set(message);
            }
        });
        assertFalse(accepted);
        assertNotNull(error.get());
        assertTrue(error.get().contains(String.valueOf(ExtensionSettings.MAX_BATCH_TARGETS)));
        assertEquals(0, transportCalls.get());
    }

    private LookupRun runSingle(LookupQuery q, boolean forceRefresh) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<LookupRun> out = new AtomicReference<>();
        assertTrue(coordinator.submitSingleLookup(q, forceRefresh, new NoopCallbacks() {
            @Override
            public void onRunCompleted(LookupRun run) {
                out.set(run);
            }

            @Override
            public void onFinished() {
                latch.countDown();
            }
        }));
        assertTrue(latch.await(5, TimeUnit.SECONDS));
        return out.get();
    }

    private LookupRun runNextPage(LookupRun run) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<LookupRun> out = new AtomicReference<>();
        assertTrue(coordinator.submitNextPage(run, new NoopCallbacks() {
            @Override
            public void onRunCompleted(LookupRun updated) {
                out.set(updated);
            }

            @Override
            public void onFinished() {
                latch.countDown();
            }
        }));
        assertTrue(latch.await(5, TimeUnit.SECONDS));
        return out.get();
    }

    private static class NoopCallbacks implements LookupCoordinator.RunCallbacks {
        @Override public void onStatus(String statusMessage) {}
        @Override public void onRateLimitUpdate(RateLimitState state) {}
        @Override public void onRunCompleted(LookupRun run) {}
        @Override public void onBatchCompleted(int succeeded, int failed, boolean cancelled) {}
        @Override public void onBulkCsvCompleted(ThcApiClient.BulkCsvResult result) {}
        @Override public void onError(String message) {}
        @Override public void onFinished() {}
    }
}
