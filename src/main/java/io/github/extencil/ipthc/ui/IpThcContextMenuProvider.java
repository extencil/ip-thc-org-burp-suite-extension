package io.github.extencil.ipthc.ui;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Range;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import io.github.extencil.ipthc.api.LookupMode;
import io.github.extencil.ipthc.validation.TargetValidator;
import io.github.extencil.ipthc.validation.ValidationResult;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.BiConsumer;

/**
 * Adds on-demand right-click menu items in Proxy History, Site Map, Target,
 * Repeater, and HTTP message editor selections.
 * Invalid targets appear disabled with a short "(Invalid)" label.
 * Does not retain references to HttpRequestResponse objects.
 */
public final class IpThcContextMenuProvider implements ContextMenuItemsProvider {

    private static final int MAX_SELECTION_LEN = 300;

    private final TargetValidator validator;
    private final BiConsumer<LookupMode, String> lookupTrigger;

    public IpThcContextMenuProvider(TargetValidator validator, BiConsumer<LookupMode, String> lookupTrigger) {
        this.validator = validator;
        this.lookupTrigger = lookupTrigger;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        if (!isSupportedContext(event)) {
            return Collections.emptyList();
        }

        String candidate = extractCandidateTarget(event);
        ValidationResult res = validator.validateAny(candidate);
        List<Component> items = new ArrayList<>();

        if (!res.isValid()) {
            items.add(disabledItem("Lookup Subdomains (Invalid)"));
            items.add(disabledItem("Lookup Reverse CNAMEs (Invalid)"));
            items.add(disabledItem("Lookup Reverse DNS (Invalid)"));
            return items;
        }

        if (res.isDomain()) {
            String host = res.normalizedTarget();
            String apex = res.apexDomain();
            if (res.isApexDomain()) {
                items.add(enabledItem("Lookup Subdomains (" + apex + ")", () -> lookupTrigger.accept(LookupMode.SUBDOMAINS, apex)));
            } else {
                items.add(enabledItem("Lookup Subdomains (Apex: " + apex + ")", () -> lookupTrigger.accept(LookupMode.SUBDOMAINS, apex)));
                items.add(enabledItem("Lookup Subdomains (Exact: " + host + ")", () -> lookupTrigger.accept(LookupMode.SUBDOMAINS, host)));
            }
            items.add(enabledItem("Lookup Reverse CNAMEs (" + host + ")", () -> lookupTrigger.accept(LookupMode.CNAME, host)));
            items.add(disabledItem("Lookup Reverse DNS (Invalid — not an IP)"));
            return items;
        }

        // Valid public IP or supported IPv4 CIDR
        String ip = res.normalizedTarget();
        items.add(enabledItem("Lookup Reverse DNS (" + ip + ")", () -> lookupTrigger.accept(LookupMode.RDNS, ip)));
        items.add(disabledItem("Lookup Subdomains (Invalid — IP address)"));
        items.add(disabledItem("Lookup Reverse CNAMEs (Invalid — IP address)"));
        return items;
    }

    private static boolean isSupportedContext(ContextMenuEvent event) {
        if (event == null) {
            return false;
        }
        boolean supportedTool = event.isFromTool(
                ToolType.PROXY,
                ToolType.TARGET,
                ToolType.REPEATER,
                ToolType.INTRUDER,
                ToolType.LOGGER,
                ToolType.ORGANIZER
        );
        if (!supportedTool) {
            return false;
        }
        boolean hasEditor = event.messageEditorRequestResponse().isPresent();
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        boolean hasSelected = selected != null && !selected.isEmpty();
        return hasEditor || hasSelected;
    }

    static String extractCandidateTarget(ContextMenuEvent event) {
        if (event == null) {
            return null;
        }
        // 1. Prefer highlighted selection in HTTP message editor if present
        Optional<MessageEditorHttpRequestResponse> editorOpt = event.messageEditorRequestResponse();
        if (editorOpt.isPresent()) {
            MessageEditorHttpRequestResponse editor = editorOpt.get();
            Optional<Range> rangeOpt = editor.selectionOffsets();
            if (rangeOpt.isPresent()) {
                Range range = rangeOpt.get();
                int start = range.startIndexInclusive();
                int end = range.endIndexExclusive();
                if (end > start && (end - start) <= MAX_SELECTION_LEN) {
                    HttpRequestResponse rr = editor.requestResponse();
                    ByteArray source = null;
                    if (editor.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.REQUEST && rr.request() != null) {
                        source = rr.request().toByteArray();
                    } else if (editor.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.RESPONSE && rr.response() != null) {
                        source = rr.response().toByteArray();
                    }
                    if (source != null && end <= source.length()) {
                        byte[] slice = source.subArray(start, end).getBytes();
                        String selectedText = new String(slice, StandardCharsets.UTF_8).trim();
                        if (!selectedText.isEmpty()) {
                            return selectedText;
                        }
                    }
                }
            }
            HttpRequestResponse rr = editor.requestResponse();
            if (rr != null && rr.httpService() != null) {
                return rr.httpService().host();
            }
        }

        // 2. Fallback to first selected HTTP item's host (Proxy History, Site Map, Target, Logger)
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (selected != null && !selected.isEmpty()) {
            HttpRequestResponse first = selected.get(0);
            if (first != null && first.httpService() != null) {
                return first.httpService().host();
            }
        }
        return null;
    }

    private static JMenuItem enabledItem(String label, Runnable action) {
        JMenuItem item = new JMenuItem(label);
        item.putClientProperty("html.disable", Boolean.TRUE);
        item.addActionListener(e -> action.run());
        return item;
    }

    private static JMenuItem disabledItem(String label) {
        JMenuItem item = new JMenuItem(label);
        item.putClientProperty("html.disable", Boolean.TRUE);
        item.setEnabled(false);
        return item;
    }
}
