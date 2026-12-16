package io.github.extencil.ipthc.service;

import burp.api.montoya.persistence.PersistedObject;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.logging.ExtensionLogger;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Manages lookup run history backed by Burp Montoya PersistedObject (extensionData).
 * - Automatically persists inside .burp project files in Burp Suite Professional.
 * - Automatically remains memory-only in Burp Suite Community Edition.
 * - Drops the oldest runs to stay within MAX_HISTORY_RUNS (50) and MAX_HISTORY_ROWS (10,000),
 *   so large Burp projects stay lightweight.
 */
public final class HistoryRepository {

    public interface StringStore {
        String get(String key);
        void set(String key, String value);
        void delete(String key);
    }

    private static final String STORAGE_KEY = "ip_thc_lookup_history_v1";

    private final StringStore store;
    private final int maxRuns;
    private final int maxRows;
    private final ExtensionLogger logger;
    private final ObjectMapper mapper;
    private final List<LookupRun> runs = new ArrayList<>();

    public HistoryRepository(PersistedObject extensionData, ExtensionLogger logger) {
        this(new StringStore() {
            @Override
            public String get(String key) {
                return extensionData.getString(key);
            }

            @Override
            public void set(String key, String value) {
                extensionData.setString(key, value);
            }

            @Override
            public void delete(String key) {
                extensionData.deleteString(key);
            }
        }, ExtensionSettings.MAX_HISTORY_RUNS, ExtensionSettings.MAX_HISTORY_ROWS, logger);
    }

    public HistoryRepository(StringStore store, int maxRuns, int maxRows, ExtensionLogger logger) {
        this.store = store;
        this.maxRuns = Math.max(1, maxRuns);
        this.maxRows = Math.max(1, maxRows);
        this.logger = logger;
        this.mapper = new ObjectMapper()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
        loadFromStore();
    }

    private synchronized void loadFromStore() {
        runs.clear();
        String json = store.get(STORAGE_KEY);
        if (json == null || json.isBlank()) {
            return;
        }
        try {
            List<LookupRun> loaded = mapper.readValue(json, new TypeReference<>() {
            });
            if (loaded != null) {
                runs.addAll(loaded);
                enforceCaps();
                String runWord = runs.size() == 1 ? "run" : "runs";
                logger.info("Restored " + runs.size() + " persisted lookup " + runWord + " from Burp project data.");
            }
        } catch (IOException e) {
            logger.error("Failed to deserialize persisted lookup history; starting with clean history.", e);
            runs.clear();
        }
    }

    public synchronized void addOrUpdateRun(LookupRun run) {
        if (run == null) {
            return;
        }
        runs.removeIf(existing -> existing.getId().equals(run.getId()));
        runs.add(0, run); // newest first
        enforceCaps();
        persist();
    }

    public synchronized List<LookupRun> listRuns() {
        return Collections.unmodifiableList(new ArrayList<>(runs));
    }

    public synchronized boolean markSeen(String runId) {
        if (runId == null) {
            return false;
        }
        for (LookupRun r : runs) {
            if (runId.equals(r.getId()) && r.isUnseen()) {
                r.setUnseen(false);
                persist();
                return true;
            }
        }
        return false;
    }

    public synchronized boolean markAllSeen() {
        boolean changed = false;
        for (LookupRun r : runs) {
            if (r.isUnseen()) {
                r.setUnseen(false);
                changed = true;
            }
        }
        if (changed) {
            persist();
        }
        return changed;
    }

    public synchronized void clear() {
        runs.clear();
        store.delete(STORAGE_KEY);
        logger.info("Cleared lookup history.");
    }

    private void enforceCaps() {
        while (runs.size() > maxRuns) {
            runs.remove(runs.size() - 1);
        }
        while (runs.size() > 1 && totalRows() > maxRows) {
            runs.remove(runs.size() - 1);
        }
        // If even a single run exceeds maxRows, trim its persisted tail cleanly.
        if (runs.size() == 1 && totalRows() > maxRows) {
            LookupRun single = runs.get(0);
            List<LookupRecord> trimmed = new ArrayList<>(single.getRecords().subList(0, maxRows));
            single.setRecords(trimmed);
        }
    }

    private int totalRows() {
        int sum = 0;
        for (LookupRun r : runs) {
            sum += r.getRecords().size();
        }
        return sum;
    }

    private void persist() {
        try {
            String json = mapper.writeValueAsString(runs);
            store.set(STORAGE_KEY, json);
        } catch (IOException e) {
            logger.error("Failed to persist lookup history to Burp project data.", e);
        }
    }
}
