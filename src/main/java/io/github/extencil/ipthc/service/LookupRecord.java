package io.github.extencil.ipthc.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Unified normalized result record across Subdomains, Reverse DNS, and Reverse CNAME lookups.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record LookupRecord(
        String domain,
        String apexDomain,
        String tld,
        String ipAddress,
        String asn,
        String organization,
        String country,
        String city,
        String lastSeenOn
) {
    public LookupRecord {
        domain = safe(domain);
        apexDomain = safe(apexDomain);
        tld = safe(tld);
        ipAddress = safe(ipAddress);
        asn = safe(asn);
        organization = safe(organization);
        country = safe(country);
        city = safe(city);
        lastSeenOn = safe(lastSeenOn);
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
