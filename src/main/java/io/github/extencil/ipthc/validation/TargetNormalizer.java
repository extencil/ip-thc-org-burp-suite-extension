package io.github.extencil.ipthc.validation;

import java.net.IDN;
import java.util.Locale;

/**
 * Normalizes raw user or HTTP-extracted inputs (URLs, Host headers, bracketed IPv6,
 * CIDRs, or plain hostnames/IPs) without performing any DNS lookups.
 */
public final class TargetNormalizer {

    private TargetNormalizer() {
    }

    public static String normalize(String raw) {
        if (raw == null) {
            return null;
        }
        String s = raw.trim();
        if (s.isEmpty()) {
            return null;
        }
        // Reject control characters or embedded whitespace immediately.
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c == 0x7F) {
                return null;
            }
        }

        // Strip URL scheme if present (http://, https://, etc.).
        int schemeIdx = s.indexOf("://");
        if (schemeIdx >= 0) {
            String scheme = s.substring(0, schemeIdx).toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) {
                return null;
            }
            s = s.substring(schemeIdx + 3);
            if (s.isEmpty()) {
                return null;
            }
            // Strip path, query, fragment from URLs.
            int cut = firstIndexOfAny(s, '/', '?', '#');
            if (cut >= 0) {
                s = s.substring(0, cut);
            }
            // Reject credentials in URL authority (user:pass@host) to avoid spoofing confusion.
            if (s.contains("@")) {
                return null;
            }
        } else {
            // If not a URL, strip trailing slashes only if it is NOT an IPv4 CIDR like 8.8.8.0/24.
            if (s.contains("?") || s.contains("#") || s.contains("@")) {
                return null;
            }
            while (s.endsWith("/")) {
                s = s.substring(0, s.length() - 1);
            }
        }

        if (s.isEmpty()) {
            return null;
        }

        // Handle bracketed IPv6, e.g. [2606:4700:4700::1111] or [2606:4700:4700::1111]:443
        if (s.startsWith("[")) {
            int closeBracket = s.indexOf(']');
            if (closeBracket <= 1) {
                return null;
            }
            String after = s.substring(closeBracket + 1);
            if (!after.isEmpty()) {
                if (!after.startsWith(":") || !isValidPort(after.substring(1))) {
                    return null;
                }
            }
            s = s.substring(1, closeBracket);
        } else {
            // Strip optional :port for IPv4/hostnames (single colon only, so bare IPv6 stays intact).
            int firstColon = s.indexOf(':');
            int lastColon = s.lastIndexOf(':');
            if (firstColon > 0 && firstColon == lastColon) {
                String portPart = s.substring(firstColon + 1);
                if (!isValidPort(portPart)) {
                    return null;
                }
                s = s.substring(0, firstColon);
            }
        }

        // Strip a single trailing DNS root dot.
        if (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        if (s.isEmpty()) {
            return null;
        }

        s = s.toLowerCase(Locale.ROOT);

        // If it contains non-ASCII characters (IDN domain), convert to punycode safely.
        if (!isPureAscii(s)) {
            if (s.contains("/") || s.contains(":")) {
                return null;
            }
            try {
                s = IDN.toASCII(s, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }

        return s.isEmpty() ? null : s;
    }

    private static int firstIndexOfAny(String s, char... chars) {
        int best = -1;
        for (char c : chars) {
            int idx = s.indexOf(c);
            if (idx >= 0 && (best < 0 || idx < best)) {
                best = idx;
            }
        }
        return best;
    }

    private static boolean isValidPort(String portStr) {
        if (portStr == null || portStr.isEmpty() || portStr.length() > 5) {
            return false;
        }
        for (int i = 0; i < portStr.length(); i++) {
            if (!Character.isDigit(portStr.charAt(i))) {
                return false;
            }
        }
        int port = Integer.parseInt(portStr);
        return port >= 1 && port <= 65535;
    }

    private static boolean isPureAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7F) {
                return false;
            }
        }
        return true;
    }
}
