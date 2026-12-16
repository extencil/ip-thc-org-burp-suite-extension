package io.github.extencil.ipthc.validation;

import java.util.Locale;
import java.util.Set;

/**
 * Offline domain/hostname validator backed by RFC 1035/1123 syntax rules
 * and the bundled Mozilla Public Suffix List (ICANN section).
 */
public final class DomainValidator {

    private static final Set<String> RESERVED_NON_PUBLIC_TLDS = Set.of(
            "local", "localhost", "internal", "lan", "home", "corp",
            "localdomain", "invalid", "test", "example", "onion", "arpa",
            "intranet", "private", "home.arpa"
    );

    private final PublicSuffixList psl;

    public DomainValidator(PublicSuffixList psl) {
        this.psl = psl;
    }

    public ValidationResult validate(String normalized) {
        if (normalized == null || normalized.isBlank()) {
            return ValidationResult.invalid("Empty domain");
        }
        if (normalized.contains("/") || normalized.contains(":")) {
            return ValidationResult.invalid("Enter only the domain, without a path, port, or CIDR");
        }
        if (normalized.startsWith("*.")) {
            return ValidationResult.invalid("Remove the wildcard and query the domain instead");
        }
        if (IpAddressValidator.looksLikeIpOrCidr(normalized)) {
            return ValidationResult.invalid("Target is an IP address, not a domain");
        }
        if (normalized.length() > 253) {
            return ValidationResult.invalid("Domain exceeds 253 characters");
        }
        if (normalized.startsWith(".") || normalized.endsWith(".")) {
            return ValidationResult.invalid("Domain has leading or trailing dot");
        }

        String[] labels = normalized.split("\\.", -1);
        if (labels.length < 2) {
            return ValidationResult.invalid("Single-label hostname is not a public domain");
        }

        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) {
                return ValidationResult.invalid("Invalid DNS label length");
            }
            if (label.startsWith("-") || label.endsWith("-")) {
                return ValidationResult.invalid("DNS label cannot start or end with a hyphen");
            }
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                boolean validChar = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                if (!validChar) {
                    return ValidationResult.invalid("Invalid character '" + c + "' in domain");
                }
            }
        }

        String tld = labels[labels.length - 1];
        if (RESERVED_NON_PUBLIC_TLDS.contains(tld)) {
            return ValidationResult.invalid("Reserved or local TLD (." + tld + ")");
        }
        if (isAllDigits(tld)) {
            return ValidationResult.invalid("Numeric TLD is not valid");
        }

        String publicSuffix = psl.findPublicSuffix(normalized);
        if (publicSuffix == null) {
            return ValidationResult.invalid("Unknown or non-ICANN TLD (." + tld + ")");
        }

        // Single-label bare TLDs (e.g. "com", "br") are already rejected above (labels.length < 2).
        // Multi-label ICANN public suffixes (e.g. "net.br", "co.uk", "com.br") are accepted
        // because the official IP.THC.ORG API supports querying them directly.
        String apexDomain = psl.extractApexDomain(normalized);
        if (apexDomain == null) {
            apexDomain = normalized;
        }

        return ValidationResult.validDomain(normalized, apexDomain, publicSuffix, tld);
    }

    public static boolean isWildcardDomain(String domain) {
        return domain != null && domain.trim().startsWith("*.");
    }

    public static boolean hasUnderscoreLabel(String domain) {
        return domain != null && domain.contains("_");
    }

    /**
     * Checks whether a discovered domain from IP.THC.ORG is safe and sensible
     * to send to Burp Repeater or add to Burp Target Scope (excludes wildcards,
     * underscore DNS service records such as _dmarc, whitespace, and malformed names).
     */
    public boolean isHttpActionableHost(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank()) {
            return false;
        }
        if (isWildcardDomain(rawDomain) || hasUnderscoreLabel(rawDomain)) {
            return false;
        }
        String normalized = TargetNormalizer.normalize(rawDomain);
        if (normalized == null) {
            return false;
        }
        return validate(normalized).isValid();
    }

    /**
     * Extracts the registrable apex domain even from a wildcard or underscore
     * result row (e.g., "*.cloud.google.com" -> "google.com").
     */
    public String extractApexFromResultDomain(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank()) {
            return "";
        }
        String candidate = rawDomain.trim().toLowerCase(Locale.ROOT);
        while (candidate.startsWith("*.")) {
            candidate = candidate.substring(2);
        }
        while (candidate.endsWith(".")) {
            candidate = candidate.substring(0, candidate.length() - 1);
        }
        String apex = psl.extractApexDomain(candidate);
        return apex != null ? apex : "";
    }

    public String extractTldFromResultDomain(String rawDomain) {
        if (rawDomain == null || rawDomain.isBlank()) {
            return "";
        }
        String candidate = rawDomain.trim().toLowerCase(Locale.ROOT);
        while (candidate.endsWith(".")) {
            candidate = candidate.substring(0, candidate.length() - 1);
        }
        return psl.extractTld(candidate);
    }

    private static boolean isAllDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return false;
            }
        }
        return !s.isEmpty();
    }
}
