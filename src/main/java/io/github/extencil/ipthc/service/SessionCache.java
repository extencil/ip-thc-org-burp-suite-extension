package io.github.extencil.ipthc.service;

import io.github.extencil.ipthc.api.ThcApiClient;
import io.github.extencil.ipthc.config.ExtensionSettings;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * Bounded LRU in-memory session cache preventing accidental duplicate lookups
 * from consuming IP.THC.ORG tokens.
 */
public final class SessionCache {

    private record Entry(ThcApiClient.LookupPageResult value, long storedAtEpochMs) {
    }

    private final int maxEntries;
    private final LongSupplier clockMs;
    private final Map<LookupQuery, Entry> lru;

    public SessionCache() {
        this(ExtensionSettings.MAX_CACHE_ENTRIES, System::currentTimeMillis);
    }

    public SessionCache(int maxEntries, LongSupplier clockMs) {
        this.maxEntries = Math.max(1, maxEntries);
        this.clockMs = clockMs;
        this.lru = new LinkedHashMap<>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<LookupQuery, Entry> eldest) {
                return size() > SessionCache.this.maxEntries;
            }
        };
    }

    public synchronized Optional<ThcApiClient.LookupPageResult> get(LookupQuery key, int ttlMinutes) {
        if (ttlMinutes <= 0 || key == null) {
            return Optional.empty();
        }
        Entry entry = lru.get(key);
        if (entry == null) {
            return Optional.empty();
        }
        long ttlMs = ttlMinutes * 60_000L;
        if (clockMs.getAsLong() - entry.storedAtEpochMs() > ttlMs) {
            lru.remove(key);
            return Optional.empty();
        }
        return Optional.of(entry.value());
    }

    public synchronized void put(LookupQuery key, ThcApiClient.LookupPageResult value) {
        if (key == null || value == null) {
            return;
        }
        lru.put(key, new Entry(value, clockMs.getAsLong()));
    }

    public synchronized void clear() {
        lru.clear();
    }

    public synchronized int size() {
        return lru.size();
    }
}
