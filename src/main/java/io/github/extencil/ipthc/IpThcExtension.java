package io.github.extencil.ipthc;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import io.github.extencil.ipthc.api.BurpHttpTransport;
import io.github.extencil.ipthc.api.RateLimiter;
import io.github.extencil.ipthc.api.ThcApiClient;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.config.SettingsManager;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.service.BurpIntegrationService;
import io.github.extencil.ipthc.service.HistoryRepository;
import io.github.extencil.ipthc.service.LookupCoordinator;
import io.github.extencil.ipthc.service.SessionCache;
import io.github.extencil.ipthc.ui.IpThcContextMenuProvider;
import io.github.extencil.ipthc.ui.IpThcSuiteTab;
import io.github.extencil.ipthc.validation.PublicSuffixList;
import io.github.extencil.ipthc.validation.TargetValidator;

/**
 * Main Burp Suite Montoya API entry point for:
 * Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG
 */
public final class IpThcExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(ExtensionSettings.EXTENSION_NAME);

        SettingsManager settingsManager = new SettingsManager(api);
        ExtensionLogger logger = new ExtensionLogger(api.logging(), settingsManager::isDebugEnabled);

        PublicSuffixList psl = PublicSuffixList.getDefault();
        TargetValidator validator = new TargetValidator(psl);

        RateLimiter rateLimiter = new RateLimiter();
        BurpHttpTransport transport = new BurpHttpTransport(api);
        ThcApiClient apiClient = new ThcApiClient(transport, rateLimiter, validator.domainValidator(), logger);

        SessionCache sessionCache = new SessionCache();
        HistoryRepository historyRepository = new HistoryRepository(api.persistence().extensionData(), logger);
        BurpIntegrationService burpIntegration = new BurpIntegrationService(api, validator.domainValidator(), logger);

        LookupCoordinator coordinator = new LookupCoordinator(
                apiClient,
                sessionCache,
                historyRepository,
                rateLimiter,
                settingsManager::snapshot,
                logger
        );

        IpThcSuiteTab suiteTab = new IpThcSuiteTab(
                api,
                validator,
                settingsManager,
                historyRepository,
                coordinator,
                burpIntegration,
                logger
        );
        api.userInterface().applyThemeToComponent(suiteTab);
        api.userInterface().registerSuiteTab("IP.THC.ORG", suiteTab);

        IpThcContextMenuProvider contextMenuProvider = new IpThcContextMenuProvider(
                validator,
                suiteTab::triggerLookupFromExternal
        );
        api.userInterface().registerContextMenuItemsProvider(contextMenuProvider);

        api.extension().registerUnloadingHandler(() -> {
            logger.info("Unloading " + ExtensionSettings.EXTENSION_NAME + " — shutting down background workers...");
            coordinator.shutdown();
            suiteTab.shutdown();
            sessionCache.clear();
            burpIntegration.clearCache();
            logger.info("Unloaded cleanly.");
        });

        logger.info("Loaded " + ExtensionSettings.EXTENSION_NAME + " v" + ExtensionSettings.EXTENSION_VERSION
                + " (bundled ICANN PSL rules: " + psl.ruleCount() + ").");
    }
}
