package io.github.extencil.ipthc.service;

import io.github.extencil.ipthc.api.LookupMode;
import io.github.extencil.ipthc.api.RateLimitState;
import io.github.extencil.ipthc.api.RateLimiter;
import io.github.extencil.ipthc.api.ThcApiClient;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.logging.ExtensionLogger;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Runs lookups on one background thread:
 * - Keeps network work off the Swing Event Dispatch Thread (EDT)
 * - Sends API requests one at a time, never in parallel
 * - Reports exceptions to Extension Errors
 * - Handles cancellation and shuts down the ExecutorService on unload
 */
public final class LookupCoordinator {

    public interface RunCallbacks {
        void onStatus(String statusMessage);
        void onRateLimitUpdate(RateLimitState state);
        void onRunCompleted(LookupRun run);
        void onBatchCompleted(int succeeded, int failed, boolean cancelled);
        void onBulkCsvCompleted(ThcApiClient.BulkCsvResult result);
        void onError(String message);
        void onFinished();
    }

    private final ThcApiClient client;
    private final SessionCache sessionCache;
    private final HistoryRepository historyRepository;
    private final RateLimiter rateLimiter;
    private final Supplier<ExtensionSettings> settingsSupplier;
    private final ExtensionLogger logger;
    private final ExecutorService executor;

    private final AtomicBoolean busy = new AtomicBoolean(false);
    private final AtomicBoolean cancelFlag = new AtomicBoolean(false);
    private volatile Future<?> activeTask;

    public LookupCoordinator(
            ThcApiClient client,
            SessionCache sessionCache,
            HistoryRepository historyRepository,
            RateLimiter rateLimiter,
            Supplier<ExtensionSettings> settingsSupplier,
            ExtensionLogger logger) {
        this.client = client;
        this.sessionCache = sessionCache;
        this.historyRepository = historyRepository;
        this.rateLimiter = rateLimiter;
        this.settingsSupplier = settingsSupplier;
        this.logger = logger;
        this.executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ip-thc-lookup-worker");
            t.setDaemon(true);
            return t;
        });
    }

    public boolean isBusy() {
        return busy.get();
    }

    public void cancelCurrent() {
        cancelFlag.set(true);
        Future<?> f = activeTask;
        if (f != null) {
            f.cancel(true);
        }
        logger.info("Cancellation requested by user.");
    }

    public boolean submitSingleLookup(LookupQuery query, boolean forceRefresh, RunCallbacks callbacks) {
        if (!busy.compareAndSet(false, true)) {
            callbacks.onError("Another lookup is already in progress. Wait or click Cancel.");
            return false;
        }
        cancelFlag.set(false);
        activeTask = executor.submit(() -> {
            try {
                ExtensionSettings settings = settingsSupplier.get();
                LookupRun run = executeSinglePage(query, forceRefresh, settings, callbacks::onStatus, callbacks::onRateLimitUpdate);
                if (run != null) {
                    historyRepository.addOrUpdateRun(run);
                    callbacks.onRunCompleted(run);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                logger.info("Lookup cancelled: mode=" + query.mode() + " target=" + query.target());
                callbacks.onStatus("Cancelled.");
            } catch (Throwable t) {
                logger.error("Lookup failed for target=" + query.target() + ": " + t.getMessage(), t);
                callbacks.onError(t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage());
            } finally {
                busy.set(false);
                callbacks.onFinished();
            }
        });
        return true;
    }

    public boolean submitNextPage(LookupRun existingRun, RunCallbacks callbacks) {
        if (existingRun == null || !existingRun.hasNextPage()) {
            return false;
        }
        if (!busy.compareAndSet(false, true)) {
            callbacks.onError("Another lookup is already in progress. Wait or click Cancel.");
            return false;
        }
        cancelFlag.set(false);
        activeTask = executor.submit(() -> {
            try {
                ExtensionSettings settings = settingsSupplier.get();
                LookupQuery nextQuery = existingRun.toNextPageQuery();
                int nextPageNum = existingRun.getPagesLoaded() + 1;
                logger.info(String.format("Loading page %d: mode=%s target=%s limit=%d",
                        nextPageNum, nextQuery.mode(), nextQuery.target(), nextQuery.limit()));
                callbacks.onStatus("Loading page " + nextPageNum + " for " + nextQuery.target() + "...");

                Optional<ThcApiClient.LookupPageResult> cached = sessionCache.get(nextQuery, settings.cacheTtlMinutes());
                ThcApiClient.LookupPageResult page;
                boolean fromCache;
                if (cached.isPresent()) {
                    page = cached.get();
                    fromCache = true;
                    logger.info("Page " + nextPageNum + " served from local session cache (0 tokens spent): " + nextQuery.target());
                } else {
                    page = client.lookup(nextQuery, settings, cancelFlag::get, callbacks::onStatus);
                    sessionCache.put(nextQuery, page);
                    fromCache = false;
                    callbacks.onRateLimitUpdate(page.rateLimitState());
                    logger.info(String.format("Page %d completed: target=%s returned=%d (hasNext=%s, %dms)",
                            nextPageNum, nextQuery.target(), page.records().size(), !page.nextPageState().isEmpty(), page.elapsedMs()));
                }

                existingRun.appendPage(
                        page.records(),
                        page.matchingRecords(),
                        page.countUnavailable(),
                        page.nextPageState(),
                        page.comment(),
                        fromCache
                );
                historyRepository.addOrUpdateRun(existingRun);
                callbacks.onRunCompleted(existingRun);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                logger.info("Next-page lookup cancelled for target=" + existingRun.getTarget());
                callbacks.onStatus("Cancelled.");
            } catch (Throwable t) {
                logger.error("Failed loading next page for target=" + existingRun.getTarget() + ": " + t.getMessage(), t);
                callbacks.onError(t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage());
            } finally {
                busy.set(false);
                callbacks.onFinished();
            }
        });
        return true;
    }

    public boolean submitBatchLookup(
            LookupMode mode,
            List<String> validTargets,
            String apexFilter,
            List<String> tldFilters,
            boolean forceRefresh,
            RunCallbacks callbacks) {
        if (validTargets == null || validTargets.isEmpty()) {
            callbacks.onError("No valid targets in batch.");
            return false;
        }
        if (validTargets.size() > ExtensionSettings.MAX_BATCH_TARGETS) {
            callbacks.onError("Batch exceeds maximum allowed size of " + ExtensionSettings.MAX_BATCH_TARGETS + " targets.");
            return false;
        }
        if (!busy.compareAndSet(false, true)) {
            callbacks.onError("Another lookup is already in progress. Wait or click Cancel.");
            return false;
        }
        cancelFlag.set(false);
        activeTask = executor.submit(() -> {
            int ok = 0;
            int fail = 0;
            boolean wasCancelled = false;
            try {
                ExtensionSettings settings = settingsSupplier.get();
                int total = validTargets.size();
                logger.info(String.format("Batch lookup started: mode=%s targets=%d limit=%d", mode, total, settings.pageLimit()));
                for (int i = 0; i < total; i++) {
                    if (cancelFlag.get() || Thread.currentThread().isInterrupted()) {
                        wasCancelled = true;
                        break;
                    }
                    String target = validTargets.get(i);
                    int idx = i + 1;
                    callbacks.onStatus(String.format("Batch %d/%d: querying %s...", idx, total, target));
                    LookupQuery query = new LookupQuery(mode, target, "", settings.pageLimit(), apexFilter, tldFilters);
                    try {
                        LookupRun run = executeSinglePage(query, forceRefresh, settings, callbacks::onStatus, callbacks::onRateLimitUpdate);
                        if (run != null) {
                            historyRepository.addOrUpdateRun(run);
                            callbacks.onRunCompleted(run);
                            ok++;
                        }
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        wasCancelled = true;
                        break;
                    } catch (Exception ex) {
                        fail++;
                        logger.error(String.format("Batch item %d/%d failed (%s): %s", idx, total, target, ex.getMessage()), ex);
                    }
                }
                logger.info(String.format("Batch lookup finished: mode=%s ok=%d failed=%d cancelled=%s", mode, ok, fail, wasCancelled));
                callbacks.onBatchCompleted(ok, fail, wasCancelled);
            } catch (Throwable t) {
                logger.error("Unexpected batch failure: " + t.getMessage(), t);
                callbacks.onError(t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage());
            } finally {
                busy.set(false);
                callbacks.onFinished();
            }
        });
        return true;
    }

    public boolean submitBulkCsvDownload(
            LookupQuery query,
            int csvLimit,
            boolean hideHeader,
            Path destinationFile,
            RunCallbacks callbacks) {
        if (!busy.compareAndSet(false, true)) {
            callbacks.onError("Another lookup is already in progress. Wait or click Cancel.");
            return false;
        }
        cancelFlag.set(false);
        activeTask = executor.submit(() -> {
            try {
                ExtensionSettings settings = settingsSupplier.get();
                logger.info(String.format("Bulk CSV download started: mode=%s target=%s cap=%d cost=3-tokens file=%s",
                        query.mode(), query.target(), csvLimit, destinationFile));
                callbacks.onStatus("Downloading Bulk CSV for " + query.target() + " (3 tokens)...");

                ThcApiClient.BulkCsvResult result = client.downloadBulkCsv(
                        query, csvLimit, hideHeader, destinationFile, settings, cancelFlag::get, callbacks::onStatus);
                callbacks.onRateLimitUpdate(result.rateLimitState());
                logger.info(String.format("Bulk CSV download completed: target=%s rows=%d bytes=%d file=%s (%dms)",
                        query.target(), result.dataRowCount(), result.bytesWritten(), destinationFile, result.elapsedMs()));
                callbacks.onBulkCsvCompleted(result);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                logger.info("Bulk CSV download cancelled for target=" + query.target());
                callbacks.onStatus("Bulk CSV download cancelled.");
            } catch (Throwable t) {
                logger.error("Bulk CSV download failed for target=" + query.target() + ": " + t.getMessage(), t);
                callbacks.onError(t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage());
            } finally {
                busy.set(false);
                callbacks.onFinished();
            }
        });
        return true;
    }

    private LookupRun executeSinglePage(
            LookupQuery query,
            boolean forceRefresh,
            ExtensionSettings settings,
            Consumer<String> statusNotifier,
            Consumer<RateLimitState> quotaNotifier) throws Exception {
        if (!forceRefresh) {
            Optional<ThcApiClient.LookupPageResult> cached = sessionCache.get(query, settings.cacheTtlMinutes());
            if (cached.isPresent()) {
                ThcApiClient.LookupPageResult p = cached.get();
                logger.info(String.format("Lookup served from local session cache (0 tokens spent): mode=%s target=%s rows=%d",
                        query.mode(), query.target(), p.records().size()));
                quotaNotifier.accept(rateLimiter.latestState());
                return new LookupRun(
                        query.mode(), query.target(), query.apexDomainFilter(), query.tldFilters(),
                        query.limit(), p.matchingRecords(), p.countUnavailable(),
                        p.nextPageState(), 1, p.comment(), true, p.records()
                );
            }
        }

        logger.info(String.format("Lookup started: mode=%s target=%s limit=%d%s",
                query.mode(), query.target(), query.limit(), forceRefresh ? " (force-refresh)" : ""));
        statusNotifier.accept("Querying IP.THC.ORG (" + query.mode().displayName() + ") for " + query.target() + "...");

        ThcApiClient.LookupPageResult p = client.lookup(query, settings, cancelFlag::get, statusNotifier);
        sessionCache.put(query, p);
        quotaNotifier.accept(p.rateLimitState());

        String totalDisplay = p.countUnavailable() ? "unavailable" : String.valueOf(p.matchingRecords());
        logger.info(String.format("Lookup completed: mode=%s target=%s returned=%d/%s (hasNext=%s, %dms)",
                query.mode(), query.target(), p.records().size(), totalDisplay, !p.nextPageState().isEmpty(), p.elapsedMs()));

        return new LookupRun(
                query.mode(), query.target(), query.apexDomainFilter(), query.tldFilters(),
                query.limit(), p.matchingRecords(), p.countUnavailable(),
                p.nextPageState(), 1, p.comment(), false, p.records()
        );
    }

    public void shutdown() {
        cancelFlag.set(true);
        Future<?> f = activeTask;
        if (f != null) {
            f.cancel(true);
        }
        executor.shutdownNow();
    }
}
