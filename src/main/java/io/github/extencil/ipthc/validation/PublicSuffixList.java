package io.github.extencil.ipthc.validation;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Offline parser for the Mozilla Public Suffix List (ICANN section only).
 * Using the ICANN section ensures platforms like github.io or herokuapp.com
 * remain queryable apex domains while multi-level country TLDs like co.uk
 * or com.br are accurately recognized as public suffixes.
 */
public final class PublicSuffixList {

    private static final String RESOURCE_PATH = "/psl/public_suffix_list.dat";
    private static final String BEGIN_ICANN = "===BEGIN ICANN DOMAINS===";
    private static final String END_ICANN = "===END ICANN DOMAINS===";

    private static volatile PublicSuffixList defaultInstance;

    private final Set<String> exactRules;
    private final Set<String> wildcardRules; // stored without leading "*."
    private final Set<String> exceptionRules; // stored without leading "!"
    private final Set<String> validTlds;

    private PublicSuffixList(
            Set<String> exactRules,
            Set<String> wildcardRules,
            Set<String> exceptionRules,
            Set<String> validTlds) {
        this.exactRules = Collections.unmodifiableSet(exactRules);
        this.wildcardRules = Collections.unmodifiableSet(wildcardRules);
        this.exceptionRules = Collections.unmodifiableSet(exceptionRules);
        this.validTlds = Collections.unmodifiableSet(validTlds);
    }

    public static PublicSuffixList getDefault() {
        PublicSuffixList instance = defaultInstance;
        if (instance == null) {
            synchronized (PublicSuffixList.class) {
                instance = defaultInstance;
                if (instance == null) {
                    instance = loadBundled();
                    defaultInstance = instance;
                }
            }
        }
        return instance;
    }

    private static PublicSuffixList loadBundled() {
        InputStream stream = PublicSuffixList.class.getResourceAsStream(RESOURCE_PATH);
        if (stream == null) {
            throw new IllegalStateException("Bundled Mozilla Public Suffix List not found at " + RESOURCE_PATH);
        }
        try (Reader reader = new InputStreamReader(stream, StandardCharsets.UTF_8)) {
            return parse(reader);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load bundled Mozilla Public Suffix List", e);
        }
    }

    public static PublicSuffixList parse(Reader reader) throws IOException {
        Set<String> exact = new HashSet<>();
        Set<String> wildcard = new HashSet<>();
        Set<String> exception = new HashSet<>();
        Set<String> tlds = new HashSet<>();

        boolean hasMarkers = false;
        boolean inIcann = false;

        try (BufferedReader br = new BufferedReader(reader)) {
            String rawLine;
            while ((rawLine = br.readLine()) != null) {
                String line = rawLine.trim();
                if (line.isEmpty()) {
                    continue;
                }
                if (line.startsWith("//")) {
                    if (line.contains(BEGIN_ICANN)) {
                        hasMarkers = true;
                        inIcann = true;
                    } else if (line.contains(END_ICANN)) {
                        inIcann = false;
                    }
                    continue;
                }
                if (hasMarkers && !inIcann) {
                    continue;
                }
                int spaceIdx = line.indexOf(' ');
                if (spaceIdx > 0) {
                    line = line.substring(0, spaceIdx);
                }
                if (line.startsWith("!")) {
                    String ascii = toAsciiRule(line.substring(1));
                    if (ascii != null) {
                        exception.add(ascii);
                        addRightmostTld(ascii, tlds);
                    }
                } else if (line.startsWith("*.")) {
                    String ascii = toAsciiRule(line.substring(2));
                    if (ascii != null) {
                        wildcard.add(ascii);
                        addRightmostTld(ascii, tlds);
                    }
                } else {
                    String ascii = toAsciiRule(line);
                    if (ascii != null) {
                        exact.add(ascii);
                        addRightmostTld(ascii, tlds);
                    }
                }
            }
        }
        return new PublicSuffixList(exact, wildcard, exception, tlds);
    }

    private static String toAsciiRule(String rule) {
        if (rule == null || rule.isBlank()) {
            return null;
        }
        String trimmed = rule.trim().toLowerCase(Locale.ROOT);
        while (trimmed.endsWith(".")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.isEmpty()) {
            return null;
        }
        try {
            return IDN.toASCII(trimmed, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static void addRightmostTld(String asciiRule, Set<String> tlds) {
        int lastDot = asciiRule.lastIndexOf('.');
        String tld = lastDot >= 0 ? asciiRule.substring(lastDot + 1) : asciiRule;
        if (!tld.isEmpty()) {
            tlds.add(tld);
        }
    }

    public boolean isValidTld(String tld) {
        if (tld == null || tld.isBlank()) {
            return false;
        }
        String normalized = tld.trim().toLowerCase(Locale.ROOT);
        if (normalized.startsWith(".")) {
            normalized = normalized.substring(1);
        }
        return validTlds.contains(normalized);
    }

    public int ruleCount() {
        return exactRules.size() + wildcardRules.size() + exceptionRules.size();
    }

    /**
     * Finds the longest matching ICANN public suffix for a normalized ASCII domain,
     * or returns null if the domain's TLD is not recognized in the ICANN PSL.
     */
    public String findPublicSuffix(String normalizedDomain) {
        if (normalizedDomain == null || normalizedDomain.isBlank()) {
            return null;
        }
        String domain = normalizedDomain.toLowerCase(Locale.ROOT);
        if (domain.startsWith(".") || domain.endsWith(".")) {
            return null;
        }
        String[] labels = domain.split("\\.");
        if (labels.length == 0) {
            return null;
        }
        String rightmostTld = labels[labels.length - 1];
        if (!validTlds.contains(rightmostTld)) {
            return null;
        }

        // Longest-match search per Mozilla PSL algorithm:
        // exception rule takes priority and strips its leftmost label.
        for (int i = 0; i < labels.length; i++) {
            String candidate = joinFrom(labels, i);
            if (exceptionRules.contains(candidate)) {
                if (i + 1 < labels.length) {
                    return joinFrom(labels, i + 1);
                }
                return null;
            }
            if (exactRules.contains(candidate)) {
                return candidate;
            }
            if (i + 1 < labels.length) {
                String tail = joinFrom(labels, i + 1);
                if (wildcardRules.contains(tail)) {
                    return candidate;
                }
            }
        }
        return null;
    }

    /**
     * Extracts the registrable apex domain (1 label + ICANN public suffix),
     * or returns null if the input is itself a bare public suffix or has an unknown TLD.
     */
    public String extractApexDomain(String normalizedDomain) {
        String publicSuffix = findPublicSuffix(normalizedDomain);
        if (publicSuffix == null) {
            return null;
        }
        String domain = normalizedDomain.toLowerCase(Locale.ROOT);
        if (domain.equals(publicSuffix)) {
            return null; // bare public suffix, e.g. "co.uk" or "com"
        }
        String[] domainLabels = domain.split("\\.");
        String[] suffixLabels = publicSuffix.split("\\.");
        if (domainLabels.length <= suffixLabels.length) {
            return null;
        }
        int startIdx = domainLabels.length - suffixLabels.length - 1;
        return joinFrom(domainLabels, startIdx);
    }

    public String extractTld(String normalizedDomain) {
        if (normalizedDomain == null || normalizedDomain.isBlank()) {
            return "";
        }
        int lastDot = normalizedDomain.lastIndexOf('.');
        return lastDot >= 0 ? normalizedDomain.substring(lastDot + 1).toLowerCase(Locale.ROOT) : "";
    }

    private static String joinFrom(String[] labels, int startIdx) {
        return String.join(".", Arrays.copyOfRange(labels, startIdx, labels.length));
    }
}
