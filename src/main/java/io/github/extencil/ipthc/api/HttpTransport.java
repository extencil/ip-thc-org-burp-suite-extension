package io.github.extencil.ipthc.api;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Testable HTTP transport abstraction implemented via Montoya's Burp HTTP engine in production.
 */
public interface HttpTransport {

    record TransportRequest(
            String method,
            String baseUrl,
            String pathAndQuery,
            Map<String, String> headers,
            byte[] body
    ) {
    }

    record TransportResponse(
            int statusCode,
            Map<String, String> lowercaseHeaders,
            byte[] body
    ) {
        public TransportResponse {
            Map<String, String> normalized = new LinkedHashMap<>();
            if (lowercaseHeaders != null) {
                for (Map.Entry<String, String> e : lowercaseHeaders.entrySet()) {
                    if (e.getKey() != null) {
                        normalized.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue() == null ? "" : e.getValue());
                    }
                }
            }
            lowercaseHeaders = Collections.unmodifiableMap(normalized);
            body = body == null ? new byte[0] : body;
        }

        public String bodyAsUtf8() {
            return new String(body, StandardCharsets.UTF_8);
        }

        public String header(String name) {
            return lowercaseHeaders.getOrDefault(name.toLowerCase(Locale.ROOT), "");
        }
    }

    TransportResponse send(TransportRequest request) throws IOException;
}
