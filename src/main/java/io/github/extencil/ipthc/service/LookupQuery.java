package io.github.extencil.ipthc.service;

import io.github.extencil.ipthc.api.LookupMode;

import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Immutable normalized query parameters for a single IP.THC.ORG API request or cache key.
 */
public record LookupQuery(
        LookupMode mode,
        String target,
        String pageState,
        int limit,
        String apexDomainFilter,
        List<String> tldFilters
) {
    public LookupQuery {
        Objects.requireNonNull(mode, "mode");
        Objects.requireNonNull(target, "target");
        pageState = pageState == null ? "" : pageState;
        apexDomainFilter = apexDomainFilter == null ? "" : apexDomainFilter.trim();
        tldFilters = tldFilters == null
                ? Collections.emptyList()
                : tldFilters.stream().sorted().toList();
    }

    public LookupQuery withPageState(String nextPageState) {
        return new LookupQuery(mode, target, nextPageState, limit, apexDomainFilter, tldFilters);
    }
}
