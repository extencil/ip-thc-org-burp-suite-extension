package io.github.extencil.ipthc.service;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.validation.DomainValidator;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * Integrates discovered results with Burp Suite Target Scope, Site Map, and Repeater.
 * Never retains references to HttpRequestResponse objects, and caches the lightweight
 * Site Map hostname set with a short TTL (10s) to avoid repeated full site-map traversals
 * on large projects.
 */
public final class BurpIntegrationService {

    public static final long SITE_MAP_CACHE_TTL_MS = 10_000L;

    public enum BurpStatus {
        NONE("—"),
        IN_SCOPE("In Scope"),
        IN_SITEMAP("In Site Map"),
        BOTH("Scope + Site Map");

        private final String label;

        BurpStatus(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    private final MontoyaApi api;
    private final DomainValidator domainValidator;
    private final ExtensionLogger logger;
    private final LongSupplier clockMs;

    private Set<String> cachedSiteMapHosts = null;
    private long cachedSiteMapTimestampMs = 0L;

    public BurpIntegrationService(MontoyaApi api, DomainValidator domainValidator, ExtensionLogger logger) {
        this(api, domainValidator, logger, System::currentTimeMillis);
    }

    public BurpIntegrationService(
            MontoyaApi api,
            DomainValidator domainValidator,
            ExtensionLogger logger,
            LongSupplier clockMs) {
        this.api = api;
        this.domainValidator = domainValidator;
        this.logger = logger;
        this.clockMs = clockMs;
    }

    public boolean isInScope(String domain) {
        if (!domainValidator.isHttpActionableHost(domain)) {
            return false;
        }
        try {
            return api.scope().isInScope("https://" + domain + "/")
                    || api.scope().isInScope("http://" + domain + "/");
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Returns a lightweight set of lowercase hostnames present in Burp's Site Map,
     * reusing a cached snapshot for up to 10 seconds so rapid/batch lookups do not
     * repeatedly materialize the entire site map on large projects.
     */
    public Set<String> snapshotSiteMapHosts() {
        return snapshotSiteMapHosts(false);
    }

    public synchronized Set<String> snapshotSiteMapHosts(boolean forceRefresh) {
        long now = clockMs.getAsLong();
        if (!forceRefresh && cachedSiteMapHosts != null && (now - cachedSiteMapTimestampMs) < SITE_MAP_CACHE_TTL_MS) {
            return cachedSiteMapHosts;
        }

        Set<String> hosts = new HashSet<>();
        try {
            List<HttpRequestResponse> items = api.siteMap().requestResponses();
            if (items != null) {
                for (HttpRequestResponse item : items) {
                    if (item != null && item.httpService() != null && item.httpService().host() != null) {
                        hosts.add(item.httpService().host().toLowerCase(Locale.ROOT));
                    }
                }
            }
        } catch (RuntimeException e) {
            logger.warn("Could not read Burp Site Map: " + e.getMessage());
        }
        cachedSiteMapHosts = Collections.unmodifiableSet(hosts);
        cachedSiteMapTimestampMs = clockMs.getAsLong();
        return cachedSiteMapHosts;
    }

    public synchronized void clearCache() {
        cachedSiteMapHosts = null;
        cachedSiteMapTimestampMs = 0L;
    }

    public BurpStatus computeStatus(String domain, Set<String> siteMapHosts) {
        if (domain == null || domain.isBlank() || !domainValidator.isHttpActionableHost(domain)) {
            return BurpStatus.NONE;
        }
        String lower = domain.toLowerCase(Locale.ROOT);
        boolean inScope = isInScope(lower);
        boolean inSiteMap = siteMapHosts != null && siteMapHosts.contains(lower);
        if (inScope && inSiteMap) {
            return BurpStatus.BOTH;
        }
        if (inScope) {
            return BurpStatus.IN_SCOPE;
        }
        if (inSiteMap) {
            return BurpStatus.IN_SITEMAP;
        }
        return BurpStatus.NONE;
    }

    public boolean addToScope(String domain, boolean https) {
        if (!domainValidator.isHttpActionableHost(domain)) {
            logger.warn("Skipped Add to Target Scope for non-HTTP host: " + domain);
            return false;
        }
        String url = (https ? "https://" : "http://") + domain + "/";
        api.scope().includeInScope(url);
        logger.info("Added to Burp Target Scope: " + url);
        return true;
    }

    /**
     * Constructs a baseline HTTP/1.1 GET / request in Burp Repeater without sending it automatically.
     */
    public boolean sendToRepeater(String domain, boolean https) {
        if (!domainValidator.isHttpActionableHost(domain)) {
            logger.warn("Skipped Send to Repeater for non-HTTP host: " + domain);
            return false;
        }
        int port = https ? 443 : 80;
        HttpService service = HttpService.httpService(domain, port, https);
        String rawReq = "GET / HTTP/1.1\r\n"
                + "Host: " + domain + "\r\n"
                + "User-Agent: Mozilla/5.0\r\n"
                + "Accept: */*\r\n"
                + "Connection: close\r\n\r\n";
        HttpRequest request = HttpRequest.httpRequest(service, rawReq);
        api.repeater().sendToRepeater(request, "IP.THC: " + domain);
        logger.info("Sent request to Repeater: " + (https ? "https://" : "http://") + domain + "/");
        return true;
    }
}
