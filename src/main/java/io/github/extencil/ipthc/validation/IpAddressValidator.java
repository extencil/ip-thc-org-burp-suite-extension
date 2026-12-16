package io.github.extencil.ipthc.validation;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Offline IPv4, IPv4 CIDR (/8, /16, /24), and IPv6 validator.
 * Performs no DNS lookups and rejects private, loopback, link-local,
 * CGNAT, multicast, documentation, broadcast, unspecified, and reserved ranges.
 */
public final class IpAddressValidator {

    private static final long[][] RESERVED_IPV4_RANGES = {
            cidrRange("0.0.0.0", 8),         // Unspecified / current network
            cidrRange("10.0.0.0", 8),        // RFC 1918 private
            cidrRange("100.64.0.0", 10),     // RFC 6598 CGNAT
            cidrRange("127.0.0.0", 8),       // Loopback
            cidrRange("169.254.0.0", 16),    // Link-local / APIPA
            cidrRange("172.16.0.0", 12),     // RFC 1918 private
            cidrRange("192.0.0.0", 24),      // IETF protocol assignments
            cidrRange("192.0.2.0", 24),      // TEST-NET-1
            cidrRange("192.88.99.0", 24),    // Deprecated 6to4 relay anycast
            cidrRange("192.168.0.0", 16),    // RFC 1918 private
            cidrRange("198.18.0.0", 15),     // Benchmarking
            cidrRange("198.51.100.0", 24),   // TEST-NET-2
            cidrRange("203.0.113.0", 24),    // TEST-NET-3
            cidrRange("224.0.0.0", 4),       // Multicast
            cidrRange("240.0.0.0", 4)        // Reserved + 255.255.255.255 broadcast
    };

    private IpAddressValidator() {
    }

    public static ValidationResult validate(String normalized) {
        if (normalized == null || normalized.isBlank()) {
            return ValidationResult.invalid("Empty IP address");
        }

        int slashIdx = normalized.indexOf('/');
        if (slashIdx >= 0) {
            return validateCidr(normalized, slashIdx);
        }

        if (normalized.contains(":")) {
            return validateIpv6(normalized);
        }

        Long ipv4 = parseIpv4Unsigned(normalized);
        if (ipv4 == null) {
            return ValidationResult.invalid("Invalid IP address syntax");
        }
        String blockedReason = checkIpv4Range(ipv4, ipv4);
        if (blockedReason != null) {
            return ValidationResult.invalid(blockedReason);
        }
        return ValidationResult.validIp(ValidationResult.TargetKind.IPV4, formatIpv4(ipv4));
    }

    public static boolean looksLikeIpOrCidr(String normalized) {
        if (normalized == null || normalized.isBlank()) {
            return false;
        }
        if (normalized.contains(":")) {
            return true;
        }
        String base = normalized.contains("/") ? normalized.substring(0, normalized.indexOf('/')) : normalized;
        if (base.isEmpty()) {
            return false;
        }
        boolean hasDot = false;
        for (int i = 0; i < base.length(); i++) {
            char c = base.charAt(i);
            if (c == '.') {
                hasDot = true;
            } else if (c < '0' || c > '9') {
                return false;
            }
        }
        return hasDot;
    }

    private static ValidationResult validateCidr(String normalized, int slashIdx) {
        if (normalized.indexOf('/', slashIdx + 1) >= 0) {
            return ValidationResult.invalid("Malformed CIDR notation");
        }
        String ipPart = normalized.substring(0, slashIdx);
        String prefixPart = normalized.substring(slashIdx + 1);
        if (ipPart.contains(":")) {
            return ValidationResult.invalid("IPv6 CIDR ranges are not supported by IP.THC.ORG");
        }
        Long ipv4 = parseIpv4Unsigned(ipPart);
        if (ipv4 == null) {
            return ValidationResult.invalid("Invalid IPv4 address in CIDR");
        }
        if (prefixPart.isEmpty() || prefixPart.length() > 2) {
            return ValidationResult.invalid("Invalid CIDR prefix length");
        }
        for (int i = 0; i < prefixPart.length(); i++) {
            if (!Character.isDigit(prefixPart.charAt(i))) {
                return ValidationResult.invalid("Invalid CIDR prefix length");
            }
        }
        int prefix = Integer.parseInt(prefixPart);
        if (prefix != 8 && prefix != 16 && prefix != 24) {
            return ValidationResult.invalid("Unsupported CIDR mask /" + prefix + " (IP.THC.ORG only supports /8, /16, /24)");
        }

        long mask = (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
        long start = ipv4 & mask;
        long end = start | (~mask & 0xFFFFFFFFL);

        String blockedReason = checkIpv4Range(start, end);
        if (blockedReason != null) {
            return ValidationResult.invalid("CIDR overlaps non-public range: " + blockedReason);
        }
        return ValidationResult.validIp(ValidationResult.TargetKind.IPV4_CIDR, formatIpv4(start) + "/" + prefix);
    }

    private static ValidationResult validateIpv6(String normalized) {
        // Strip zone id? Reject zone ids like fe80::1%eth0 completely.
        if (normalized.contains("%")) {
            return ValidationResult.invalid("Scoped/link-local IPv6 addresses are not allowed");
        }
        byte[] bytes = parseIpv6Bytes(normalized);
        if (bytes == null) {
            return ValidationResult.invalid("Invalid IPv6 address syntax");
        }

        // Check ::/128 (unspecified) and ::1/128 (loopback)
        boolean allZeroExceptLast = true;
        for (int i = 0; i < 15; i++) {
            if (bytes[i] != 0) {
                allZeroExceptLast = false;
                break;
            }
        }
        if (allZeroExceptLast) {
            if (bytes[15] == 0) {
                return ValidationResult.invalid("Unspecified IPv6 address (::)");
            }
            if (bytes[15] == 1) {
                return ValidationResult.invalid("Loopback IPv6 address (::1)");
            }
        }

        // Check IPv4-mapped IPv6 (::ffff:0:0/96)
        boolean ipv4Mapped = true;
        for (int i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                ipv4Mapped = false;
                break;
            }
        }
        if (ipv4Mapped && (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF) {
            long embeddedIpv4 = ((long) (bytes[12] & 0xFF) << 24)
                    | ((long) (bytes[13] & 0xFF) << 16)
                    | ((long) (bytes[14] & 0xFF) << 8)
                    | (bytes[15] & 0xFFL);
            String reason = checkIpv4Range(embeddedIpv4, embeddedIpv4);
            if (reason != null) {
                return ValidationResult.invalid("IPv4-mapped non-public address: " + reason);
            }
            return ValidationResult.invalid("Use plain IPv4 instead of IPv4-mapped IPv6");
        }

        int b0 = bytes[0] & 0xFF;
        int b1 = bytes[1] & 0xFF;
        int b2 = bytes[2] & 0xFF;
        int b3 = bytes[3] & 0xFF;

        // fc00::/7 Unique Local Address (ULA)
        if ((b0 & 0xFE) == 0xFC) {
            return ValidationResult.invalid("Private IPv6 unique local address (fc00::/7)");
        }
        // fe80::/10 Link-local
        if (b0 == 0xFE && (b1 & 0xC0) == 0x80) {
            return ValidationResult.invalid("Link-local IPv6 address (fe80::/10)");
        }
        // fec0::/10 Deprecated site-local
        if (b0 == 0xFE && (b1 & 0xC0) == 0xC0) {
            return ValidationResult.invalid("Site-local IPv6 address (fec0::/10)");
        }
        // ff00::/8 Multicast
        if (b0 == 0xFF) {
            return ValidationResult.invalid("Multicast IPv6 address (ff00::/8)");
        }
        // 2001:db8::/32 Documentation
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) {
            return ValidationResult.invalid("Documentation IPv6 address (2001:db8::/32)");
        }
        // 100::/64 Discard-Only
        if (b0 == 0x01 && b1 == 0x00 && b2 == 0x00 && b3 == 0x00
                && bytes[4] == 0 && bytes[5] == 0 && bytes[6] == 0 && bytes[7] == 0) {
            return ValidationResult.invalid("Discard-only IPv6 address (100::/64)");
        }
        // Only global unicast (2000::/3) is globally routable on the public Internet.
        if ((b0 & 0xE0) != 0x20) {
            return ValidationResult.invalid("Non-global IPv6 address (outside 2000::/3)");
        }

        try {
            InetAddress addr = Inet6Address.getByAddress(bytes);
            return ValidationResult.validIp(ValidationResult.TargetKind.IPV6, compressIpv6(addr.getHostAddress()));
        } catch (UnknownHostException e) {
            return ValidationResult.invalid("Invalid IPv6 address");
        }
    }

    /**
     * Pure-numeric IPv6 parser (never triggers DNS). Supports "::" compression and
     * optional embedded IPv4 suffix (e.g. ::ffff:192.0.2.1).
     */
    static byte[] parseIpv6Bytes(String s) {
        if (s == null || s.isEmpty() || s.length() > 45) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F')
                    || c == ':' || c == '.';
            if (!ok) {
                return null;
            }
        }
        if (s.contains(":::")) {
            return null;
        }

        int doubleColon = s.indexOf("::");
        if (doubleColon >= 0 && s.indexOf("::", doubleColon + 2) >= 0) {
            return null; // more than one "::"
        }

        String leftPart;
        String rightPart;
        if (doubleColon >= 0) {
            leftPart = s.substring(0, doubleColon);
            rightPart = s.substring(doubleColon + 2);
        } else {
            leftPart = s;
            rightPart = "";
        }

        int[] leftGroups = parseHexGroups(leftPart, false);
        if (leftGroups == null) {
            return null;
        }
        int[] rightGroups = parseHexGroups(rightPart, true);
        if (rightGroups == null) {
            return null;
        }

        int totalGroups = leftGroups.length + rightGroups.length;
        if (doubleColon >= 0) {
            if (totalGroups >= 8) {
                return null; // "::" must compress at least 1 group
            }
        } else {
            if (totalGroups != 8) {
                return null;
            }
        }

        byte[] out = new byte[16];
        int pos = 0;
        for (int g : leftGroups) {
            out[pos++] = (byte) ((g >> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        int zeroGroups = 8 - totalGroups;
        pos += zeroGroups * 2;
        for (int g : rightGroups) {
            out[pos++] = (byte) ((g >> 8) & 0xFF);
            out[pos++] = (byte) (g & 0xFF);
        }
        return out;
    }

    private static int[] parseHexGroups(String part, boolean allowIpv4Tail) {
        if (part.isEmpty()) {
            return new int[0];
        }
        if (part.startsWith(":") || part.endsWith(":")) {
            return null;
        }
        String[] tokens = part.split(":", -1);
        int extra = 0;
        String last = tokens[tokens.length - 1];
        if (last.contains(".")) {
            if (!allowIpv4Tail) {
                // Embedded IPv4 can appear at end of full address without "::" too
                // Handled by caller only when rightPart is empty if needed; handle here if last token!
            }
            Long ipv4 = parseIpv4Unsigned(last);
            if (ipv4 == null) {
                return null;
            }
            extra = 1; // IPv4 takes 2 16-bit groups instead of 1
        }
        int[] groups = new int[tokens.length + extra];
        int idx = 0;
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty()) {
                return null;
            }
            if (i == tokens.length - 1 && tok.contains(".")) {
                Long ipv4 = parseIpv4Unsigned(tok);
                if (ipv4 == null) {
                    return null;
                }
                groups[idx++] = (int) ((ipv4 >> 16) & 0xFFFF);
                groups[idx++] = (int) (ipv4 & 0xFFFF);
            } else {
                if (tok.length() > 4 || tok.contains(".")) {
                    return null;
                }
                int val = Integer.parseInt(tok, 16);
                groups[idx++] = val;
            }
        }
        return groups;
    }

    /**
     * Canonical RFC 5952 IPv6 compression for consistent caching & display.
     */
    private static String compressIpv6(String fullHostAddress) {
        String[] parts = fullHostAddress.split(":");
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) {
            groups[i] = Integer.parseInt(parts[i], 16);
        }
        int bestStart = -1;
        int bestLen = 0;
        int curStart = -1;
        int curLen = 0;
        for (int i = 0; i < 8; i++) {
            if (groups[i] == 0) {
                if (curStart == -1) {
                    curStart = i;
                    curLen = 1;
                } else {
                    curLen++;
                }
                if (curLen > bestLen) {
                    bestStart = curStart;
                    bestLen = curLen;
                }
            } else {
                curStart = -1;
                curLen = 0;
            }
        }
        if (bestLen < 2) {
            bestStart = -1;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLen - 1;
            } else {
                if (i > 0 && (bestStart == -1 || i != bestStart + bestLen)) {
                    sb.append(':');
                }
                sb.append(Integer.toHexString(groups[i]));
            }
        }
        return sb.toString();
    }

    static Long parseIpv4Unsigned(String s) {
        if (s == null || s.isEmpty() || s.length() > 15) {
            return null;
        }
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        long result = 0;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            // Reject leading zeros (e.g. 010.0.0.1) to prevent octal ambiguity
            if (p.length() > 1 && p.charAt(0) == '0') {
                return null;
            }
            for (int i = 0; i < p.length(); i++) {
                if (!Character.isDigit(p.charAt(i))) {
                    return null;
                }
            }
            int octet = Integer.parseInt(p);
            if (octet < 0 || octet > 255) {
                return null;
            }
            result = (result << 8) | octet;
        }
        return result;
    }

    private static String checkIpv4Range(long start, long end) {
        for (long[] reserved : RESERVED_IPV4_RANGES) {
            if (start <= reserved[1] && end >= reserved[0]) {
                return "Private, loopback, or reserved IPv4 range";
            }
        }
        return null;
    }

    private static long[] cidrRange(String ip, int prefix) {
        long base = parseIpv4Unsigned(ip);
        long mask = prefix == 0 ? 0L : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
        long start = base & mask;
        long end = start | (~mask & 0xFFFFFFFFL);
        return new long[]{start, end};
    }

    private static String formatIpv4(long ip) {
        return ((ip >> 24) & 0xFF) + "."
                + ((ip >> 16) & 0xFF) + "."
                + ((ip >> 8) & 0xFF) + "."
                + (ip & 0xFF);
    }
}
