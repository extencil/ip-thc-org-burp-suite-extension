package io.github.extencil.ipthc.validation;

import java.util.Objects;

public final class ValidationResult {

    public enum TargetKind {
        DOMAIN,
        IPV4,
        IPV4_CIDR,
        IPV6,
        INVALID
    }

    private final boolean valid;
    private final TargetKind kind;
    private final String normalizedTarget;
    private final String apexDomain;
    private final String publicSuffix;
    private final String tld;
    private final String reason;

    private ValidationResult(
            boolean valid,
            TargetKind kind,
            String normalizedTarget,
            String apexDomain,
            String publicSuffix,
            String tld,
            String reason) {
        this.valid = valid;
        this.kind = Objects.requireNonNull(kind, "kind");
        this.normalizedTarget = normalizedTarget;
        this.apexDomain = apexDomain;
        this.publicSuffix = publicSuffix;
        this.tld = tld;
        this.reason = reason == null ? "" : reason;
    }

    public static ValidationResult validDomain(String normalizedDomain, String apexDomain, String publicSuffix, String tld) {
        return new ValidationResult(true, TargetKind.DOMAIN, normalizedDomain, apexDomain, publicSuffix, tld, "");
    }

    public static ValidationResult validIp(TargetKind kind, String normalizedIp) {
        if (kind != TargetKind.IPV4 && kind != TargetKind.IPV4_CIDR && kind != TargetKind.IPV6) {
            throw new IllegalArgumentException("Expected IP target kind, got: " + kind);
        }
        return new ValidationResult(true, kind, normalizedIp, null, null, null, "");
    }

    public static ValidationResult invalid(String reason) {
        return new ValidationResult(false, TargetKind.INVALID, null, null, null, null,
                (reason == null || reason.isBlank()) ? "Invalid target" : reason);
    }

    public boolean isValid() {
        return valid;
    }

    public TargetKind kind() {
        return kind;
    }

    public String normalizedTarget() {
        return normalizedTarget;
    }

    public String apexDomain() {
        return apexDomain;
    }

    public String publicSuffix() {
        return publicSuffix;
    }

    public String tld() {
        return tld;
    }

    public String reason() {
        return reason;
    }

    public boolean isDomain() {
        return valid && kind == TargetKind.DOMAIN;
    }

    public boolean isApexDomain() {
        return isDomain() && normalizedTarget != null && normalizedTarget.equals(apexDomain);
    }

    public boolean isIpOrCidr() {
        return valid && (kind == TargetKind.IPV4 || kind == TargetKind.IPV4_CIDR || kind == TargetKind.IPV6);
    }
}
