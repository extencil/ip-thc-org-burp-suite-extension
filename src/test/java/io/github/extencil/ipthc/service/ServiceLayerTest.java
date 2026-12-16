package io.github.extencil.ipthc.service;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.sitemap.SiteMap;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import io.github.extencil.ipthc.api.LookupMode;
import io.github.extencil.ipthc.api.RateLimitState;
import io.github.extencil.ipthc.api.RateLimiter;
import io.github.extencil.ipthc.api.ThcApiClient;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.ui.HistoryListPanel;
import io.github.extencil.ipthc.ui.IpThcContextMenuProvider;
import io.github.extencil.ipthc.ui.ResultsTablePanel;
import io.github.extencil.ipthc.validation.PublicSuffixList;
import io.github.extencil.ipthc.validation.TargetValidator;
import org.junit.jupiter.api.Test;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class ServiceLayerTest {

    @Test
    void rateLimiterEnforcesMinIntervalAndAdaptiveCooldowns() throws Exception {
        AtomicLong clock = new AtomicLong(10_000L);
        AtomicLong totalSlept = new AtomicLong(0L);
        RateLimiter limiter = new RateLimiter(2_000L, clock::get, ms -> {
            clock.addAndGet(ms);
            totalSlept.addAndGet(ms);
        });

        // First request starts immediately
        limiter.acquire(() -> false, null);
        assertEquals(0L, totalSlept.get());

        // Second immediate request waits 2000ms (<= 0.5 req/s)
        limiter.acquire(() -> false, null);
        assertEquals(2_000L, totalSlept.get());

        // Remaining < 5 triggers 15s cooldown
        limiter.recordResponse(new RateLimitState(250, "0.50", 4, true, false, clock.get()));
        limiter.acquire(() -> false, null);
        assertEquals(17_000L, totalSlept.get());

        // Remaining == 0 triggers 30s cooldown
        limiter.recordResponse(new RateLimitState(250, "0.50", 0, true, false, clock.get()));
        limiter.acquire(() -> false, null);
        assertEquals(47_000L, totalSlept.get());
    }

    @Test
    void sessionCacheHonorsTtlAndLruCap() {
        AtomicLong clock = new AtomicLong(1_000L);
        SessionCache cache = new SessionCache(2, clock::get);

        LookupQuery q1 = new LookupQuery(LookupMode.SUBDOMAINS, "a.com", "", 200, "", List.of());
        LookupQuery q2 = new LookupQuery(LookupMode.SUBDOMAINS, "b.com", "", 200, "", List.of());
        LookupQuery q3 = new LookupQuery(LookupMode.SUBDOMAINS, "c.com", "", 200, "", List.of());
        ThcApiClient.LookupPageResult dummy = new ThcApiClient.LookupPageResult(
                List.of(), 0, false, "", "", RateLimitState.unknown(), 10L);

        cache.put(q1, dummy);
        cache.put(q2, dummy);
        assertTrue(cache.get(q1, 15).isPresent()); // touch q1 so q2 is LRU

        cache.put(q3, dummy); // evicts q2
        assertTrue(cache.get(q1, 15).isPresent());
        assertTrue(cache.get(q2, 15).isEmpty());
        assertTrue(cache.get(q3, 15).isPresent());

        // Expire after 16 minutes
        clock.addAndGet(16 * 60_000L);
        assertTrue(cache.get(q1, 15).isEmpty());

        // TTL=0 disables caching
        cache.put(q1, dummy);
        assertTrue(cache.get(q1, 0).isEmpty());
    }

    @Test
    void historyRepositoryPersistsAndEnforcesFifoCaps() {
        Map<String, String> backing = new HashMap<>();
        HistoryRepository.StringStore store = new HistoryRepository.StringStore() {
            @Override
            public String get(String key) {
                return backing.get(key);
            }

            @Override
            public void set(String key, String value) {
                backing.put(key, value);
            }

            @Override
            public void delete(String key) {
                backing.remove(key);
            }
        };
        ExtensionLogger logger = new ExtensionLogger(s -> {}, s -> {}, () -> false);
        HistoryRepository repo = new HistoryRepository(store, 3, 5, logger);

        for (int i = 1; i <= 4; i++) {
            List<LookupRecord> rows = List.of(
                    new LookupRecord("sub1.t" + i + ".com", "t" + i + ".com", "com", "", "", "", "", "", ""),
                    new LookupRecord("sub2.t" + i + ".com", "t" + i + ".com", "com", "", "", "", "", "", "")
            );
            repo.addOrUpdateRun(new LookupRun(LookupMode.SUBDOMAINS, "t" + i + ".com", "", List.of(), 200, 2, false, "", 1, "", false, rows));
        }

        // Max 5 rows total => at most 2 runs of 2 rows each (4 rows <= 5; 3 runs would be 6 > 5)
        assertEquals(2, repo.listRuns().size());
        assertEquals("t4.com", repo.listRuns().get(0).getTarget());
        assertEquals("t3.com", repo.listRuns().get(1).getTarget());

        // Reloading from store restores persisted runs
        HistoryRepository reloaded = new HistoryRepository(store, 3, 5, logger);
        assertEquals(2, reloaded.listRuns().size());
        assertEquals("t4.com", reloaded.listRuns().get(0).getTarget());

        // Unseen marker lifecycle (markSeen & markAllSeen persist)
        LookupRun r0 = reloaded.listRuns().get(0);
        LookupRun r1 = reloaded.listRuns().get(1);
        r0.setUnseen(true);
        r1.setUnseen(true);
        reloaded.addOrUpdateRun(r0);
        reloaded.addOrUpdateRun(r1);
        assertTrue(reloaded.markSeen(r0.getId()));
        assertFalse(r0.isUnseen());
        assertTrue(r1.isUnseen());

        HistoryRepository reloaded2 = new HistoryRepository(store, 3, 5, logger);
        assertTrue(reloaded2.listRuns().stream().anyMatch(LookupRun::isUnseen));
        assertTrue(reloaded2.markAllSeen());
        assertFalse(reloaded2.listRuns().stream().anyMatch(LookupRun::isUnseen));

        // 3-column HistoryTableModel check (Target, Type, Lookup Time)
        HistoryListPanel.HistoryTableModel hModel = new HistoryListPanel.HistoryTableModel();
        hModel.setRuns(reloaded2.listRuns());
        assertEquals(3, hModel.getColumnCount());
        assertEquals("Target", hModel.getColumnName(0));
        assertEquals("Type", hModel.getColumnName(1));
        assertEquals("Lookup Time", hModel.getColumnName(2));
        assertEquals("SUB", hModel.getValueAt(0, 1));
        assertTrue(hModel.getValueAt(0, 2).toString().matches("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}$"));

        reloaded2.clear();
        assertTrue(reloaded2.listRuns().isEmpty());
        assertTrue(backing.isEmpty());
    }

    @Test
    void exportServiceNeutralizesCsvFormulaInjection() throws Exception {
        List<LookupRecord> rows = List.of(
                new LookupRecord("=cmd|' /C calc'!A0", "evil.com", "com", "", "", "+ORG,Inc", "-US", "@City", "2026-12-16"),
                new LookupRecord("www.thc.org", "thc.org", "org", "1.1.1.1", "13335", "CLOUDFLARENET", "US", "", "")
        );

        String csv = ExportService.formatCsv(rows);
        assertTrue(csv.contains("'=cmd|' /C calc'!A0"));
        assertTrue(csv.contains("\"'+" + "ORG,Inc\""));
        assertTrue(csv.contains("'-US"));
        assertTrue(csv.contains("'@City"));

        String txt = ExportService.formatDomainsPlainText(rows);
        assertTrue(txt.contains("www.thc.org"));

        String jsonl = ExportService.formatJsonLines(rows);
        assertEquals(2, jsonl.strip().split("\n").length);
    }

    @Test
    void extensionSettingsClampsLimitsAndSanitizesBaseUrl() {
        ExtensionSettings clamped = new ExtensionSettings(9999, 999999, 999, 99, true, "http://evil.example.com");
        assertEquals(ExtensionSettings.MAX_PAGE_LIMIT, clamped.pageLimit());
        assertEquals(ExtensionSettings.MAX_BULK_CSV_LIMIT, clamped.bulkCsvLimit());
        assertEquals(ExtensionSettings.MAX_CACHE_TTL_MINUTES, clamped.cacheTtlMinutes());
        assertEquals(ExtensionSettings.MAX_RETRIES, clamped.maxRetries());
        assertEquals(ExtensionSettings.DEFAULT_BASE_URL, clamped.baseUrl());

        ExtensionSettings localAllowed = new ExtensionSettings(10, 100, 0, 0, false, "http://127.0.0.1:8080/");
        assertEquals("http://127.0.0.1:8080", localAllowed.baseUrl());
    }

    @Test
    void lookupRunToStringUsesHumanReadableTargetAndIsoDate() {
        LookupRun run = new LookupRun(
                LookupMode.SUBDOMAINS, "net.br", "", List.of(), 200, 0, true, "", 1, "", false, List.of());
        String s = run.toString();
        assertFalse(s.contains("LookupRun@"), "toString must never leak Java class@hashcode");
        assertTrue(s.startsWith("net.br | "), "Expected '<target> | <ISO date>' format, got: " + s);
        assertTrue(s.matches("^net\\.br \\| \\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2} \\(SUB, 0\\)$"), "Unexpected label: " + s);
    }

    @Test
    void lookupModesHaveBeginnerFriendlyPrefillsAndCleanDefaultColumns() {
        assertEquals("1.1.1.1", LookupMode.RDNS.defaultPrefill());
        assertEquals("Enter IP or Range (/8, /16, /24)", LookupMode.RDNS.inputPlaceholder());
        assertEquals("microsoft.com", LookupMode.SUBDOMAINS.defaultPrefill());
        assertEquals("Enter a domain", LookupMode.SUBDOMAINS.inputPlaceholder());
        assertEquals("hashnode.network", LookupMode.CNAME.defaultPrefill());
        assertEquals("Enter a domain", LookupMode.CNAME.inputPlaceholder());

        // Subdomains hides Burp Status, IP, ASN, Org, Country, City by default
        List<Integer> subCols = ResultsTablePanel.defaultVisibleColumnsFor(LookupMode.SUBDOMAINS);
        assertEquals(List.of(ResultsTablePanel.COL_DOMAIN, ResultsTablePanel.COL_APEX, ResultsTablePanel.COL_TLD, ResultsTablePanel.COL_LAST_SEEN), subCols);

        // rDNS hides Burp Status, Country, City, Last Seen by default
        List<Integer> rdnsCols = ResultsTablePanel.defaultVisibleColumnsFor(LookupMode.RDNS);
        assertEquals(List.of(ResultsTablePanel.COL_DOMAIN, ResultsTablePanel.COL_APEX, ResultsTablePanel.COL_TLD,
                ResultsTablePanel.COL_IP, ResultsTablePanel.COL_ASN, ResultsTablePanel.COL_ORG), rdnsCols);

        // CNAME keeps only Domain, Apex, TLD by default
        List<Integer> cnameCols = ResultsTablePanel.defaultVisibleColumnsFor(LookupMode.CNAME);
        assertEquals(List.of(ResultsTablePanel.COL_DOMAIN, ResultsTablePanel.COL_APEX, ResultsTablePanel.COL_TLD), cnameCols);
    }

    @Test
    void contextMenuProviderEnablesAndDisablesCorrectly() {
        TargetValidator validator = new TargetValidator(PublicSuffixList.getDefault());
        List<String> triggered = new ArrayList<>();
        IpThcContextMenuProvider provider = new IpThcContextMenuProvider(validator, (m, t) -> triggered.add(m.name() + ":" + t));

        // 1. Invalid private IP -> all 3 disabled
        ContextMenuEvent privateIpEvent = mockHostEvent("192.168.1.50");
        List<Component> privateItems = provider.provideMenuItems(privateIpEvent);
        assertEquals(3, privateItems.size());
        for (Component c : privateItems) {
            JMenuItem item = (JMenuItem) c;
            assertFalse(item.isEnabled());
            assertTrue(item.getText().contains("Invalid"));
        }

        // 2. Non-apex domain -> Apex + Exact Subdomains enabled, CNAME enabled, rDNS disabled
        ContextMenuEvent subEvent = mockHostEvent("api.staging.example.com");
        List<Component> subItems = provider.provideMenuItems(subEvent);
        assertEquals(4, subItems.size());
        assertTrue(subItems.get(0).isEnabled());
        assertTrue(((JMenuItem) subItems.get(0)).getText().contains("Apex: example.com"));
        assertTrue(subItems.get(1).isEnabled());
        assertTrue(((JMenuItem) subItems.get(1)).getText().contains("Exact: api.staging.example.com"));
        assertTrue(subItems.get(2).isEnabled());
        assertFalse(subItems.get(3).isEnabled());

        ((JMenuItem) subItems.get(0)).doClick();
        assertEquals(List.of("SUBDOMAINS:example.com"), triggered);

        // 3. Public IP -> rDNS enabled, Subdomains & CNAME disabled
        ContextMenuEvent pubIpEvent = mockHostEvent("1.1.1.1");
        List<Component> ipItems = provider.provideMenuItems(pubIpEvent);
        assertEquals(3, ipItems.size());
        assertTrue(ipItems.get(0).isEnabled());
        assertFalse(ipItems.get(1).isEnabled());
        assertFalse(ipItems.get(2).isEnabled());

        // 4. Selected text in message editor overrides host header
        ContextMenuEvent selEvent = mockSelectionEvent("127.0.0.1", "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Ref: github.io\r\n\r\n", "github.io");
        List<Component> selItems = provider.provideMenuItems(selEvent);
        assertTrue(selItems.get(0).isEnabled());
        assertTrue(((JMenuItem) selItems.get(0)).getText().contains("github.io"));

        // 5. Unsupported tool context returns empty list (no placeholder menu clutter)
        ContextMenuEvent unsupportedEvent = mock(ContextMenuEvent.class);
        when(unsupportedEvent.isFromTool(any(ToolType[].class))).thenReturn(false);
        assertTrue(provider.provideMenuItems(unsupportedEvent).isEmpty());
    }

    @Test
    void siteMapSnapshotUsesShortTtlCacheAndSupportsForceRefresh() {
        MontoyaApi api = mock(MontoyaApi.class);
        SiteMap siteMap = mock(SiteMap.class);
        HttpRequestResponse rr = mock(HttpRequestResponse.class);
        HttpService svc = mock(HttpService.class);
        when(svc.host()).thenReturn("Example.COM");
        when(rr.httpService()).thenReturn(svc);
        when(siteMap.requestResponses()).thenReturn(List.of(rr));
        when(api.siteMap()).thenReturn(siteMap);

        AtomicLong clock = new AtomicLong(100_000L);
        ExtensionLogger logger = new ExtensionLogger(s -> {}, s -> {}, () -> false);
        BurpIntegrationService integration = new BurpIntegrationService(
                api, new TargetValidator(PublicSuffixList.getDefault()).domainValidator(), logger, clock::get);

        // First call reads SiteMap
        assertTrue(integration.snapshotSiteMapHosts().contains("example.com"));
        // Within 10s TTL -> reuses cache without re-reading SiteMap
        clock.addAndGet(5_000L);
        assertTrue(integration.snapshotSiteMapHosts().contains("example.com"));
        verify(siteMap, times(1)).requestResponses();

        // Explicit forceRefresh bypasses TTL
        integration.snapshotSiteMapHosts(true);
        verify(siteMap, times(2)).requestResponses();

        // After 10s TTL expires -> reads SiteMap again
        clock.addAndGet(BurpIntegrationService.SITE_MAP_CACHE_TTL_MS + 1);
        integration.snapshotSiteMapHosts();
        verify(siteMap, times(3)).requestResponses();
    }

    private static ContextMenuEvent mockHostEvent(String host) {
        ContextMenuEvent event = mock(ContextMenuEvent.class);
        HttpRequestResponse rr = mock(HttpRequestResponse.class);
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn(host);
        when(rr.httpService()).thenReturn(service);
        when(event.isFromTool(any(ToolType[].class))).thenReturn(true);
        when(event.messageEditorRequestResponse()).thenReturn(Optional.empty());
        when(event.selectedRequestResponses()).thenReturn(List.of(rr));
        return event;
    }

    private static ContextMenuEvent mockSelectionEvent(String host, String rawReq, String selectedSubstring) {
        ContextMenuEvent event = mock(ContextMenuEvent.class);
        MessageEditorHttpRequestResponse editor = mock(MessageEditorHttpRequestResponse.class);
        HttpRequestResponse rr = mock(HttpRequestResponse.class);
        HttpRequest req = mock(HttpRequest.class);
        HttpService service = mock(HttpService.class);
        ByteArray fullBytes = mock(ByteArray.class);
        ByteArray subBytes = mock(ByteArray.class);

        int start = rawReq.indexOf(selectedSubstring);
        int end = start + selectedSubstring.length();
        Range range = mock(Range.class);
        when(range.startIndexInclusive()).thenReturn(start);
        when(range.endIndexExclusive()).thenReturn(end);

        when(fullBytes.length()).thenReturn(rawReq.length());
        when(subBytes.getBytes()).thenReturn(selectedSubstring.getBytes(StandardCharsets.UTF_8));
        when(fullBytes.subArray(start, end)).thenReturn(subBytes);
        when(req.toByteArray()).thenReturn(fullBytes);
        when(service.host()).thenReturn(host);
        when(rr.httpService()).thenReturn(service);
        when(rr.request()).thenReturn(req);

        when(editor.selectionOffsets()).thenReturn(Optional.of(range));
        when(editor.selectionContext()).thenReturn(MessageEditorHttpRequestResponse.SelectionContext.REQUEST);
        when(editor.requestResponse()).thenReturn(rr);
        when(event.isFromTool(any(ToolType[].class))).thenReturn(true);
        when(event.messageEditorRequestResponse()).thenReturn(Optional.of(editor));
        when(event.selectedRequestResponses()).thenReturn(List.of());
        return event;
    }
}
