package io.github.extencil.ipthc.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.github.extencil.ipthc.api.LookupMode;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Represents a lookup session (one or more fetched pages for a target) stored in History.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class LookupRun {

    private static final DateTimeFormatter ISO_LOCAL_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss");

    private String id;
    private long timestampEpochMs;
    private LookupMode mode;
    private String target;
    private String apexDomainFilter;
    private List<String> tldFilters;
    private int limit;
    private int matchingRecords;
    private boolean countUnavailable;
    private String nextPageState;
    private int pagesLoaded;
    private String comment;
    private boolean fromLocalCache;
    private boolean unseen;
    private List<LookupRecord> records;

    public LookupRun() {
        this.id = UUID.randomUUID().toString();
        this.tldFilters = new ArrayList<>();
        this.records = new ArrayList<>();
    }

    public LookupRun(
            LookupMode mode,
            String target,
            String apexDomainFilter,
            List<String> tldFilters,
            int limit,
            int matchingRecords,
            boolean countUnavailable,
            String nextPageState,
            int pagesLoaded,
            String comment,
            boolean fromLocalCache,
            List<LookupRecord> records) {
        this.id = UUID.randomUUID().toString();
        this.timestampEpochMs = System.currentTimeMillis();
        this.mode = mode;
        this.target = target;
        this.apexDomainFilter = apexDomainFilter == null ? "" : apexDomainFilter;
        this.tldFilters = tldFilters == null ? new ArrayList<>() : new ArrayList<>(tldFilters);
        this.limit = limit;
        this.matchingRecords = matchingRecords;
        this.countUnavailable = countUnavailable;
        this.nextPageState = nextPageState == null ? "" : nextPageState;
        this.pagesLoaded = pagesLoaded;
        this.comment = comment == null ? "" : comment;
        this.fromLocalCache = fromLocalCache;
        this.records = dedupeRecords(records);
    }

    public void appendPage(
            List<LookupRecord> newRecords,
            int matchingRecords,
            boolean countUnavailable,
            String nextPageState,
            String comment,
            boolean fromLocalCache) {
        List<LookupRecord> merged = new ArrayList<>(this.records);
        if (newRecords != null) {
            merged.addAll(newRecords);
        }
        this.records = dedupeRecords(merged);
        this.matchingRecords = matchingRecords;
        this.countUnavailable = countUnavailable;
        this.nextPageState = nextPageState == null ? "" : nextPageState;
        this.pagesLoaded++;
        this.comment = comment == null ? "" : comment;
        this.fromLocalCache = fromLocalCache;
        this.timestampEpochMs = System.currentTimeMillis();
    }

    private static List<LookupRecord> dedupeRecords(List<LookupRecord> raw) {
        if (raw == null || raw.isEmpty()) {
            return new ArrayList<>();
        }
        Map<String, LookupRecord> unique = new LinkedHashMap<>();
        for (LookupRecord r : raw) {
            if (r == null || r.domain().isEmpty()) {
                continue;
            }
            String key = r.domain() + "|" + r.ipAddress();
            unique.putIfAbsent(key, r);
        }
        return new ArrayList<>(unique.values());
    }

    public boolean hasNextPage() {
        return nextPageState != null && !nextPageState.isBlank();
    }

    public String progressSummary() {
        int loaded = records == null ? 0 : records.size();
        String totalPart = countUnavailable
                ? "total unavailable"
                : ("of " + matchingRecords);
        String cacheTag = fromLocalCache ? " [Local Cache]" : "";
        String pageWord = pagesLoaded == 1 ? "page" : "pages";
        return String.format("Showing %d (%s) | %d %s%s", loaded, totalPart, pagesLoaded, pageWord, cacheTag);
    }

    public String shortModeTag() {
        if (mode == null) {
            return "?";
        }
        return switch (mode) {
            case SUBDOMAINS -> "SUB";
            case RDNS -> "rDNS";
            case CNAME -> "CNAME";
        };
    }

    public String isoLookupTime() {
        return Instant.ofEpochMilli(timestampEpochMs)
                .atZone(ZoneId.systemDefault())
                .format(ISO_LOCAL_FMT);
    }

    public String historyLabel() {
        int count = records == null ? 0 : records.size();
        return String.format("%s | %s (%s, %d)", target == null ? "" : target, isoLookupTime(), shortModeTag(), count);
    }

    @Override
    public String toString() {
        return historyLabel();
    }

    public LookupQuery toNextPageQuery() {
        return new LookupQuery(mode, target, nextPageState, limit, apexDomainFilter, tldFilters);
    }

    public LookupQuery toFirstPageQuery() {
        return new LookupQuery(mode, target, "", limit, apexDomainFilter, tldFilters);
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public long getTimestampEpochMs() {
        return timestampEpochMs;
    }

    public void setTimestampEpochMs(long timestampEpochMs) {
        this.timestampEpochMs = timestampEpochMs;
    }

    public LookupMode getMode() {
        return mode;
    }

    public void setMode(LookupMode mode) {
        this.mode = mode;
    }

    public String getTarget() {
        return target;
    }

    public void setTarget(String target) {
        this.target = target;
    }

    public String getApexDomainFilter() {
        return apexDomainFilter;
    }

    public void setApexDomainFilter(String apexDomainFilter) {
        this.apexDomainFilter = apexDomainFilter;
    }

    public List<String> getTldFilters() {
        return tldFilters == null ? Collections.emptyList() : tldFilters;
    }

    public void setTldFilters(List<String> tldFilters) {
        this.tldFilters = tldFilters == null ? new ArrayList<>() : new ArrayList<>(tldFilters);
    }

    public int getLimit() {
        return limit;
    }

    public void setLimit(int limit) {
        this.limit = limit;
    }

    public int getMatchingRecords() {
        return matchingRecords;
    }

    public void setMatchingRecords(int matchingRecords) {
        this.matchingRecords = matchingRecords;
    }

    public boolean isCountUnavailable() {
        return countUnavailable;
    }

    public void setCountUnavailable(boolean countUnavailable) {
        this.countUnavailable = countUnavailable;
    }

    public String getNextPageState() {
        return nextPageState;
    }

    public void setNextPageState(String nextPageState) {
        this.nextPageState = nextPageState;
    }

    public int getPagesLoaded() {
        return pagesLoaded;
    }

    public void setPagesLoaded(int pagesLoaded) {
        this.pagesLoaded = pagesLoaded;
    }

    public String getComment() {
        return comment;
    }

    public void setComment(String comment) {
        this.comment = comment;
    }

    public boolean isFromLocalCache() {
        return fromLocalCache;
    }

    public void setFromLocalCache(boolean fromLocalCache) {
        this.fromLocalCache = fromLocalCache;
    }

    public boolean isUnseen() {
        return unseen;
    }

    public void setUnseen(boolean unseen) {
        this.unseen = unseen;
    }

    public List<LookupRecord> getRecords() {
        return records == null ? Collections.emptyList() : records;
    }

    public void setRecords(List<LookupRecord> records) {
        this.records = records == null ? new ArrayList<>() : new ArrayList<>(records);
    }
}
