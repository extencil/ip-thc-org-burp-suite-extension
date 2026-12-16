package io.github.extencil.ipthc.api;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.io.IOException;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Production HTTP transport backed by Burp Suite's Montoya api.http().sendRequest(),
 * automatically obeying Burp upstream proxies, SOCKS, and TLS settings per BApp Store guidelines.
 */
public final class BurpHttpTransport implements HttpTransport {

    private final MontoyaApi api;

    public BurpHttpTransport(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public TransportResponse send(TransportRequest request) throws IOException {
        URI baseUri;
        try {
            baseUri = URI.create(request.baseUrl());
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid base URL: " + request.baseUrl(), e);
        }

        String scheme = baseUri.getScheme() == null ? "https" : baseUri.getScheme().toLowerCase(Locale.ROOT);
        boolean secure = "https".equals(scheme);
        String host = baseUri.getHost();
        if (host == null || host.isBlank()) {
            throw new IOException("Missing host in base URL: " + request.baseUrl());
        }
        int port = baseUri.getPort() > 0 ? baseUri.getPort() : (secure ? 443 : 80);

        String basePath = baseUri.getRawPath();
        if (basePath == null || basePath.equals("/")) {
            basePath = "";
        } else if (basePath.endsWith("/")) {
            basePath = basePath.substring(0, basePath.length() - 1);
        }
        String fullPath = basePath + request.pathAndQuery();

        String hostHeader = (port == 443 && secure) || (port == 80 && !secure)
                ? host
                : host + ":" + port;

        StringBuilder raw = new StringBuilder();
        raw.append(request.method()).append(' ').append(fullPath).append(" HTTP/1.1\r\n");
        raw.append("Host: ").append(hostHeader).append("\r\n");
        for (Map.Entry<String, String> h : request.headers().entrySet()) {
            raw.append(h.getKey()).append(": ").append(h.getValue()).append("\r\n");
        }
        byte[] body = request.body() == null ? new byte[0] : request.body();
        if (body.length > 0) {
            raw.append("Content-Length: ").append(body.length).append("\r\n");
        }
        raw.append("Connection: close\r\n\r\n");

        HttpService service = HttpService.httpService(host, port, secure);
        HttpRequest httpRequest = HttpRequest.httpRequest(service, raw.toString());
        if (body.length > 0) {
            httpRequest = httpRequest.withBody(ByteArray.byteArray(body));
        }

        HttpRequestResponse reqResp;
        try {
            reqResp = secure
                    ? api.http().sendRequest(httpRequest, RequestOptions.requestOptions().withUpstreamTLSVerification())
                    : api.http().sendRequest(httpRequest);
        } catch (RuntimeException e) {
            throw new IOException("Burp HTTP request failed: " + e.getMessage(), e);
        }

        if (reqResp == null || !reqResp.hasResponse()) {
            throw new IOException("No HTTP response received from " + hostHeader);
        }

        HttpResponse response = reqResp.response();
        Map<String, String> headers = new LinkedHashMap<>();
        for (HttpHeader header : response.headers()) {
            headers.put(header.name().toLowerCase(Locale.ROOT), header.value());
        }

        byte[] respBytes = response.body() == null ? new byte[0] : response.body().getBytes();
        return new TransportResponse(response.statusCode(), headers, respBytes);
    }
}
