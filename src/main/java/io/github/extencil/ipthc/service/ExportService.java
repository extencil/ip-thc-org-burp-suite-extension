package io.github.extencil.ipthc.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Formats and exports lookup results to plain text, CSV (with formula-injection
 * protection), JSON, and JSONL.
 */
public final class ExportService {

    private static final ObjectMapper COMPACT_MAPPER = new ObjectMapper();
    private static final ObjectMapper PRETTY_MAPPER = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    private ExportService() {
    }

    public static String formatDomainsPlainText(List<LookupRecord> records) {
        Set<String> unique = new LinkedHashSet<>();
        for (LookupRecord r : records) {
            if (r != null && !r.domain().isBlank()) {
                unique.add(r.domain());
            }
        }
        return String.join(System.lineSeparator(), unique);
    }

    public static String formatCsv(List<LookupRecord> records) {
        StringBuilder sb = new StringBuilder();
        sb.append("domain,apex_domain,tld,ip_address,asn,organization,country,city,last_seen_on\n");
        for (LookupRecord r : records) {
            sb.append(csvCell(r.domain())).append(',')
                    .append(csvCell(r.apexDomain())).append(',')
                    .append(csvCell(r.tld())).append(',')
                    .append(csvCell(r.ipAddress())).append(',')
                    .append(csvCell(r.asn())).append(',')
                    .append(csvCell(r.organization())).append(',')
                    .append(csvCell(r.country())).append(',')
                    .append(csvCell(r.city())).append(',')
                    .append(csvCell(r.lastSeenOn())).append('\n');
        }
        return sb.toString();
    }

    public static String formatJsonLines(List<LookupRecord> records) throws JsonProcessingException {
        StringBuilder sb = new StringBuilder();
        for (LookupRecord r : records) {
            sb.append(COMPACT_MAPPER.writeValueAsString(r)).append('\n');
        }
        return sb.toString();
    }

    public static String formatPrettyJson(List<LookupRecord> records) throws JsonProcessingException {
        return PRETTY_MAPPER.writeValueAsString(records);
    }

    public static void writeUtf8File(Path path, String content) throws IOException {
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }
        Files.writeString(path, content, StandardCharsets.UTF_8);
    }

    /**
     * Escapes a CSV cell per RFC 4180 and neutralizes spreadsheet formula injection
     * (cells starting with =, +, -, @, tab, or carriage return are prefixed with ').
     */
    public static String csvCell(String raw) {
        String value = raw == null ? "" : raw;
        if (!value.isEmpty()) {
            char first = value.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                value = "'" + value;
            }
        }
        boolean needsQuotes = value.contains(",") || value.contains("\"")
                || value.contains("\n") || value.contains("\r");
        if (!needsQuotes) {
            return value;
        }
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }
}
