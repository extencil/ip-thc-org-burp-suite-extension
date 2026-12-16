package io.github.extencil.ipthc.validation;

import io.github.extencil.ipthc.api.LookupMode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Facade combining normalization, IP/CIDR validation, and PSL-backed domain validation.
 */
public final class TargetValidator {

    private final PublicSuffixList psl;
    private final DomainValidator domainValidator;

    public TargetValidator() {
        this(PublicSuffixList.getDefault());
    }

    public TargetValidator(PublicSuffixList psl) {
        this.psl = psl;
        this.domainValidator = new DomainValidator(psl);
    }

    public PublicSuffixList publicSuffixList() {
        return psl;
    }

    public DomainValidator domainValidator() {
        return domainValidator;
    }

    /**
     * Classifies and validates any target (used by Context Menu to determine
     * which lookup actions should be enabled vs. disabled).
     */
    public ValidationResult validateAny(String raw) {
        String normalized = TargetNormalizer.normalize(raw);
        if (normalized == null) {
            return ValidationResult.invalid("Empty or malformed target");
        }
        if (IpAddressValidator.looksLikeIpOrCidr(normalized)) {
            return IpAddressValidator.validate(normalized);
        }
        return domainValidator.validate(normalized);
    }

    /**
     * Validates a target for the selected lookup mode.
     */
    public ValidationResult validateForMode(String raw, LookupMode mode) {
        String normalized = TargetNormalizer.normalize(raw);
        if (normalized == null) {
            return ValidationResult.invalid("Empty or malformed target");
        }
        if (mode == LookupMode.RDNS) {
            return IpAddressValidator.validate(normalized);
        }
        return domainValidator.validate(normalized);
    }

    /**
     * Validates an optional apex_domain server filter (empty input is valid).
     */
    public ValidationResult validateOptionalApexFilter(String raw) {
        if (raw == null || raw.isBlank()) {
            return ValidationResult.validDomain("", "", "", "");
        }
        String normalized = TargetNormalizer.normalize(raw);
        if (normalized == null) {
            return ValidationResult.invalid("Malformed apex domain filter");
        }
        ValidationResult res = domainValidator.validate(normalized);
        if (!res.isValid()) {
            return ValidationResult.invalid("Invalid apex filter: " + res.reason());
        }
        if (!res.isApexDomain()) {
            return ValidationResult.invalid("Apex filter must be a registrable apex domain, for example " + res.apexDomain());
        }
        return res;
    }

    /**
     * Validates an optional comma-separated list of TLDs (empty input returns empty list).
     * Throws IllegalArgumentException with a concise reason if any TLD is invalid.
     */
    public List<String> parseAndValidateTlds(String rawCsv) {
        if (rawCsv == null || rawCsv.isBlank()) {
            return Collections.emptyList();
        }
        String[] parts = rawCsv.split(",");
        Set<String> deduped = new LinkedHashSet<>();
        for (String p : parts) {
            String t = p.trim().toLowerCase(Locale.ROOT);
            if (t.isEmpty()) {
                continue;
            }
            if (t.startsWith(".")) {
                t = t.substring(1);
            }
            if (!psl.isValidTld(t)) {
                throw new IllegalArgumentException("Invalid or unknown TLD: " + t);
            }
            deduped.add(t);
        }
        return new ArrayList<>(deduped);
    }
}
