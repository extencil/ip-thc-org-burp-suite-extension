package io.github.extencil.ipthc.api;

public enum LookupMode {
    SUBDOMAINS(
            "Subdomains",
            "/api/v1/lookup/subdomains",
            "/api/v1/subdomains/download",
            "Enter a domain",
            "microsoft.com",
            "Find subdomains under a domain, such as microsoft.com or net.br"
    ),
    RDNS(
            "Reverse DNS (rDNS)",
            "/api/v1/lookup",
            "/api/v1/download",
            "Enter IP or Range (/8, /16, /24)",
            "1.1.1.1",
            "Find domains hosted on an IP or IPv4 range (/8, /16, /24), such as 1.1.1.1 or 8.8.8.0/24"
    ),
    CNAME(
            "Reverse CNAME",
            "/api/v1/lookup/cnames",
            "/api/v1/cnames/download",
            "Enter a domain",
            "hashnode.network",
            "Find domains with a CNAME pointing to this host, such as hashnode.network or github.io"
    );

    private final String displayName;
    private final String jsonPath;
    private final String csvDownloadPath;
    private final String inputPlaceholder;
    private final String defaultPrefill;
    private final String helperHint;

    LookupMode(
            String displayName,
            String jsonPath,
            String csvDownloadPath,
            String inputPlaceholder,
            String defaultPrefill,
            String helperHint) {
        this.displayName = displayName;
        this.jsonPath = jsonPath;
        this.csvDownloadPath = csvDownloadPath;
        this.inputPlaceholder = inputPlaceholder;
        this.defaultPrefill = defaultPrefill;
        this.helperHint = helperHint;
    }

    public String displayName() {
        return displayName;
    }

    public String jsonPath() {
        return jsonPath;
    }

    public String csvDownloadPath() {
        return csvDownloadPath;
    }

    public String inputPlaceholder() {
        return inputPlaceholder;
    }

    public String defaultPrefill() {
        return defaultPrefill;
    }

    public String helperHint() {
        return helperHint;
    }

    public static boolean isDefaultPrefill(String value) {
        if (value == null) {
            return false;
        }
        String trimmed = value.trim();
        for (LookupMode m : values()) {
            if (m.defaultPrefill.equalsIgnoreCase(trimmed)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
