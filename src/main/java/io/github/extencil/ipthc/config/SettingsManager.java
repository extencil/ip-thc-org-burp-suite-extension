package io.github.extencil.ipthc.config;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.settings.SettingsPanelBuilder;
import burp.api.montoya.ui.settings.SettingsPanelPersistence;
import burp.api.montoya.ui.settings.SettingsPanelSetting;
import burp.api.montoya.ui.settings.SettingsPanelWithData;

/**
 * Registers and reads the extension's native Burp Settings panel
 * (Settings > Extensions > Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG).
 */
public final class SettingsManager {

    private static final String KEY_PAGE_LIMIT = "Default JSON page size (1-200)";
    private static final String KEY_BULK_CSV_LIMIT = "Default Bulk CSV row limit (1-50000)";
    private static final String KEY_CACHE_TTL = "How long to cache results, in minutes (0 turns the cache off; max 60)";
    private static final String KEY_MAX_RETRIES = "Retries on transient HTTP errors 408/429/5xx (0-3)";
    private static final String KEY_DEBUG_LOGGING = "Write verbose DEBUG logs to Extension Output";
    private static final String KEY_BASE_URL = "API base URL (HTTPS required; http://127.0.0.1 allowed for local testing)";

    private final SettingsPanelWithData panel;

    public SettingsManager(MontoyaApi api) {
        this.panel = SettingsPanelBuilder.settingsPanel()
                .withPersistence(SettingsPanelPersistence.USER_SETTINGS)
                .withTitle(ExtensionSettings.EXTENSION_NAME)
                .withDescription("Configure lookup defaults. Requests run sequentially at <= 0.5 req/s, and batches are capped at 25 targets.")
                .withKeywords("ip.thc.org", "thc", "subdomains", "cname", "rdns", "reverse dns", "recon")
                .withSettings(
                        SettingsPanelSetting.integerSetting(KEY_PAGE_LIMIT, ExtensionSettings.DEFAULT_PAGE_LIMIT),
                        SettingsPanelSetting.integerSetting(KEY_BULK_CSV_LIMIT, ExtensionSettings.DEFAULT_BULK_CSV_LIMIT),
                        SettingsPanelSetting.integerSetting(KEY_CACHE_TTL, ExtensionSettings.DEFAULT_CACHE_TTL_MINUTES),
                        SettingsPanelSetting.integerSetting(KEY_MAX_RETRIES, ExtensionSettings.DEFAULT_RETRIES),
                        SettingsPanelSetting.booleanSetting(KEY_DEBUG_LOGGING, false),
                        SettingsPanelSetting.stringSetting(KEY_BASE_URL, ExtensionSettings.DEFAULT_BASE_URL)
                )
                .build();
        api.userInterface().registerSettingsPanel(this.panel);
    }

    public ExtensionSettings snapshot() {
        int pageLimit = safeInt(panel.getInteger(KEY_PAGE_LIMIT), ExtensionSettings.DEFAULT_PAGE_LIMIT);
        int bulkCsvLimit = safeInt(panel.getInteger(KEY_BULK_CSV_LIMIT), ExtensionSettings.DEFAULT_BULK_CSV_LIMIT);
        int cacheTtl = safeInt(panel.getInteger(KEY_CACHE_TTL), ExtensionSettings.DEFAULT_CACHE_TTL_MINUTES);
        int maxRetries = safeInt(panel.getInteger(KEY_MAX_RETRIES), ExtensionSettings.DEFAULT_RETRIES);
        boolean debug = Boolean.TRUE.equals(panel.getBoolean(KEY_DEBUG_LOGGING));
        String baseUrl = panel.getString(KEY_BASE_URL);
        return new ExtensionSettings(pageLimit, bulkCsvLimit, cacheTtl, maxRetries, debug, baseUrl);
    }

    public boolean isDebugEnabled() {
        return Boolean.TRUE.equals(panel.getBoolean(KEY_DEBUG_LOGGING));
    }

    private static int safeInt(Integer value, int fallback) {
        return value == null ? fallback : value;
    }
}
