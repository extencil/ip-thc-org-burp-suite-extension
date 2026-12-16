package io.github.extencil.ipthc.api;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * JSON request and response DTOs matching live-verified IP.THC.ORG v1 schemas.
 */
public final class ThcApiModels {

    private ThcApiModels() {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ReverseDnsRequest(
            @JsonProperty("ip_address") String ipAddress,
            @JsonProperty("apex_domain") String apexDomain,
            @JsonProperty("tld") List<String> tld,
            @JsonProperty("page_state") String pageState,
            @JsonProperty("limit") int limit
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SubdomainRequest(
            @JsonProperty("domain") String domain,
            @JsonProperty("page_state") String pageState,
            @JsonProperty("limit") int limit
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CnameRequest(
            @JsonProperty("target_domain") String targetDomain,
            @JsonProperty("apex_domain") String apexDomain,
            @JsonProperty("page_state") String pageState,
            @JsonProperty("limit") int limit
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ReverseDnsDomain(
            @JsonProperty("apex_domain") String apexDomain,
            @JsonProperty("domain") String domain,
            @JsonProperty("country") String country,
            @JsonProperty("city") String city,
            @JsonProperty("asn") String asn,
            @JsonProperty("tld") String tld,
            @JsonProperty("organization") String organization,
            @JsonProperty("ip_address") String ipAddress,
            @JsonProperty("last_seen_on") String lastSeenOn
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ReverseDnsResponse(
            @JsonProperty("comment") String comment,
            @JsonProperty("processed_ip_address") String processedIpAddress,
            @JsonProperty("matching_records") int matchingRecords,
            @JsonProperty("count_unavailable") boolean countUnavailable,
            @JsonProperty("domains") List<ReverseDnsDomain> domains,
            @JsonProperty("next_page_state") String nextPageState
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SubdomainDomain(
            @JsonProperty("domain") String domain,
            @JsonProperty("last_seen_on") String lastSeenOn
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record SubdomainResponse(
            @JsonProperty("comment") String comment,
            @JsonProperty("processed_domain") String processedDomain,
            @JsonProperty("matching_records") int matchingRecords,
            @JsonProperty("count_unavailable") boolean countUnavailable,
            @JsonProperty("domains") List<SubdomainDomain> domains,
            @JsonProperty("next_page_state") String nextPageState
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record CnameResponse(
            @JsonProperty("comment") String comment,
            @JsonProperty("processed_target_domain") String processedTargetDomain,
            @JsonProperty("matching_records") int matchingRecords,
            @JsonProperty("count_unavailable") boolean countUnavailable,
            @JsonProperty("domains") List<String> domains,
            @JsonProperty("next_page_state") String nextPageState
    ) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ApiErrorResponse(
            @JsonProperty("status") String status,
            @JsonProperty("error") String error
    ) {
    }
}
