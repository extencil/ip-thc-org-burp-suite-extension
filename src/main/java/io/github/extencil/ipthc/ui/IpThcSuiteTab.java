package io.github.extencil.ipthc.ui;

import burp.api.montoya.MontoyaApi;
import io.github.extencil.ipthc.api.LookupMode;
import io.github.extencil.ipthc.api.RateLimitState;
import io.github.extencil.ipthc.api.ThcApiClient;
import io.github.extencil.ipthc.config.ExtensionSettings;
import io.github.extencil.ipthc.config.SettingsManager;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.service.BurpIntegrationService;
import io.github.extencil.ipthc.service.HistoryRepository;
import io.github.extencil.ipthc.service.LookupCoordinator;
import io.github.extencil.ipthc.service.LookupQuery;
import io.github.extencil.ipthc.service.LookupRecord;
import io.github.extencil.ipthc.service.LookupRun;
import io.github.extencil.ipthc.validation.TargetValidator;
import io.github.extencil.ipthc.validation.ValidationResult;

import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Main Burp Suite tab ("IP.THC.ORG") for on-demand single and batch lookups.
 * Includes pre-filled examples and placeholders, live offline validation, exact vs.
 * apex subdomain toggle, optional server filters, pagination, Bulk CSV export,
 * quota telemetry, persisted history, and Burp integration.
 */
public final class IpThcSuiteTab extends JPanel {

    private final MontoyaApi api;
    private final TargetValidator validator;
    private final SettingsManager settingsManager;
    private final HistoryRepository historyRepository;
    private final LookupCoordinator coordinator;
    private final BurpIntegrationService burpIntegration;
    private final ExtensionLogger logger;
    private final ExecutorService statusRefreshExecutor;

    // Input controls
    private final JComboBox<LookupMode> modeCombo;
    private final JRadioButton singleModeRadio;
    private final JRadioButton batchModeRadio;
    private final JPanel singlePanel;
    private final JPanel batchPanel;
    private final PlaceholderTextField singleTargetField;
    private final JTextArea batchTargetArea;
    private final JLabel helperHintLabel;
    private final JLabel validationBadge;

    // Subdomain non-apex exact vs apex selector
    private final JPanel subdomainScopePanel;
    private final JRadioButton subApexRadio;
    private final JRadioButton subExactRadio;

    // Optional server filters
    private final JPanel filterPanel;
    private final JLabel apexFilterLabel;
    private final PlaceholderTextField apexFilterField;
    private final JLabel tldFilterLabel;
    private final PlaceholderTextField tldFilterField;

    // Action buttons
    private final JButton lookupBtn;
    private final JButton forceRefreshBtn;
    private final JButton nextPageBtn;
    private final JButton bulkCsvBtn;
    private final JButton cancelBtn;

    // Telemetry & progress
    private final JLabel progressLabel;
    private final JLabel statusLabel;
    private final JLabel quotaLabel;

    // Split workspace
    private final HistoryListPanel historyPanel;
    private final ResultsTablePanel resultsPanel;

    private LookupRun activeRun;

    public IpThcSuiteTab(
            MontoyaApi api,
            TargetValidator validator,
            SettingsManager settingsManager,
            HistoryRepository historyRepository,
            LookupCoordinator coordinator,
            BurpIntegrationService burpIntegration,
            ExtensionLogger logger) {
        super(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        this.api = api;
        this.validator = validator;
        this.settingsManager = settingsManager;
        this.historyRepository = historyRepository;
        this.coordinator = coordinator;
        this.burpIntegration = burpIntegration;
        this.logger = logger;
        this.statusRefreshExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ip-thc-burp-status-worker");
            t.setDaemon(true);
            return t;
        });

        // --- Top Control Panel ---
        JPanel topPanel = new JPanel(new GridBagLayout());
        topPanel.setBorder(BorderFactory.createTitledBorder("Lookup"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;

        // Row 0: Lookup Mode + Single/Batch switch + Validation badge + ? Help button
        JPanel row0Container = new JPanel(new BorderLayout(8, 0));
        JPanel row0 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        row0.add(new JLabel("Lookup Type:"));
        this.modeCombo = new JComboBox<>(LookupMode.values());
        row0.add(modeCombo);

        this.singleModeRadio = new JRadioButton("Single Target", true);
        this.batchModeRadio = new JRadioButton("Batch (max " + ExtensionSettings.MAX_BATCH_TARGETS + ")", false);
        ButtonGroup modeGroup = new ButtonGroup();
        modeGroup.add(singleModeRadio);
        modeGroup.add(batchModeRadio);
        row0.add(singleModeRadio);
        row0.add(batchModeRadio);

        this.validationBadge = new JLabel("");
        this.validationBadge.putClientProperty("html.disable", Boolean.TRUE);
        row0.add(validationBadge);

        JButton helpBtn = new JButton("? Help");
        helpBtn.setToolTipText("Quick Guide");
        helpBtn.addActionListener(e -> HelpDialog.showDialog(suiteFrame(), api.userInterface()::applyThemeToComponent));

        row0Container.add(row0, BorderLayout.CENTER);
        row0Container.add(helpBtn, BorderLayout.EAST);

        gbc.gridx = 0;
        gbc.gridy = 0;
        topPanel.add(row0Container, gbc);

        // Row 1: Compact Single Target input (stays crisp 1-line height — never stretched by Batch box)
        this.singlePanel = new JPanel(new BorderLayout(6, 0));
        this.singlePanel.add(new JLabel("Target:"), BorderLayout.WEST);
        this.singleTargetField = new PlaceholderTextField();
        this.singleTargetField.setPlaceholder(LookupMode.SUBDOMAINS.inputPlaceholder());
        this.singleTargetField.setText(LookupMode.SUBDOMAINS.defaultPrefill());
        this.singlePanel.add(singleTargetField, BorderLayout.CENTER);

        gbc.gridy = 1;
        topPanel.add(singlePanel, gbc);

        // Row 2: Expandable Batch Target input (hidden when in Single Target mode)
        this.batchPanel = new JPanel(new BorderLayout(6, 0));
        this.batchPanel.add(new JLabel("Targets (1/line):"), BorderLayout.WEST);
        this.batchTargetArea = new JTextArea(3, 40);
        this.batchTargetArea.setToolTipText("Paste up to " + ExtensionSettings.MAX_BATCH_TARGETS + " valid targets, one per line. Runs one at a time, at most 0.5 requests/sec.");
        this.batchPanel.add(new JScrollPane(batchTargetArea), BorderLayout.CENTER);
        this.batchPanel.setVisible(false);

        gbc.gridy = 2;
        topPanel.add(batchPanel, gbc);

        // Row 3: Short hint explaining what the selected mode does
        this.helperHintLabel = new JLabel(LookupMode.SUBDOMAINS.helperHint());
        this.helperHintLabel.putClientProperty("html.disable", Boolean.TRUE);
        this.helperHintLabel.setFont(helperHintLabel.getFont().deriveFont(Font.ITALIC, Math.max(11f, helperHintLabel.getFont().getSize2D() - 1f)));
        gbc.gridy = 3;
        topPanel.add(helperHintLabel, gbc);

        // Row 4: Subdomain Exact vs Apex selector (visible only when Single Subdomain target is non-apex)
        this.subdomainScopePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        this.subApexRadio = new JRadioButton("Query Apex Domain", true);
        this.subExactRadio = new JRadioButton("Query Exact Host", false);
        this.subApexRadio.putClientProperty("html.disable", Boolean.TRUE);
        this.subExactRadio.putClientProperty("html.disable", Boolean.TRUE);
        ButtonGroup subGroup = new ButtonGroup();
        subGroup.add(subApexRadio);
        subGroup.add(subExactRadio);
        subdomainScopePanel.add(new JLabel("Subdomain Scope:"));
        subdomainScopePanel.add(subApexRadio);
        subdomainScopePanel.add(subExactRadio);
        subdomainScopePanel.setVisible(false);

        gbc.gridy = 4;
        topPanel.add(subdomainScopePanel, gbc);

        // Row 5: Optional server-side filters (apex_domain for rDNS/CNAME, tld[] for rDNS)
        this.filterPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        this.apexFilterLabel = new JLabel("Apex Filter:");
        this.apexFilterField = new PlaceholderTextField(18);
        this.apexFilterField.setPlaceholder("google.com");
        this.apexFilterField.setToolTipText("Only show results under this apex domain");
        this.tldFilterLabel = new JLabel("TLDs:");
        this.tldFilterField = new PlaceholderTextField(14);
        this.tldFilterField.setPlaceholder("com,org,net");
        this.tldFilterField.setToolTipText("Comma-separated TLDs (e.g., com,org,net)");
        filterPanel.add(apexFilterLabel);
        filterPanel.add(apexFilterField);
        filterPanel.add(tldFilterLabel);
        filterPanel.add(tldFilterField);

        gbc.gridy = 5;
        topPanel.add(filterPanel, gbc);

        // Row 6: Action buttons + progress summary
        JPanel actionsRow = new JPanel(new BorderLayout(8, 0));
        JPanel btnGroup = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        this.lookupBtn = new JButton("Lookup");
        this.lookupBtn.setFont(lookupBtn.getFont().deriveFont(Font.BOLD));
        this.forceRefreshBtn = new JButton("Force Refresh");
        this.nextPageBtn = new JButton("Load Next Page");
        this.bulkCsvBtn = new JButton("Bulk CSV Export...");
        this.cancelBtn = new JButton("Cancel");

        this.lookupBtn.setEnabled(false);
        this.forceRefreshBtn.setEnabled(false);
        this.nextPageBtn.setEnabled(false);
        this.bulkCsvBtn.setEnabled(false);
        this.cancelBtn.setEnabled(false);

        btnGroup.add(lookupBtn);
        btnGroup.add(forceRefreshBtn);
        btnGroup.add(nextPageBtn);
        btnGroup.add(bulkCsvBtn);
        btnGroup.add(cancelBtn);

        this.progressLabel = new JLabel("");
        this.progressLabel.putClientProperty("html.disable", Boolean.TRUE);

        actionsRow.add(btnGroup, BorderLayout.WEST);
        actionsRow.add(progressLabel, BorderLayout.EAST);

        gbc.gridy = 6;
        topPanel.add(actionsRow, gbc);

        // --- Center Split Pane: History Sidebar + Results Table ---
        this.historyPanel = new HistoryListPanel(
                api,
                this::onHistoryRunClicked,
                this::markAllHistoryRead,
                this::clearHistory
        );
        this.resultsPanel = new ResultsTablePanel(
                api,
                validator,
                burpIntegration,
                statusRefreshExecutor,
                this::triggerLookupFromExternal,
                () -> refreshBurpStatusesAsync(true),
                this::setStatusText,
                logger
        );

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, historyPanel, resultsPanel);
        splitPane.setDividerLocation(340);
        splitPane.setResizeWeight(0.24);

        // --- Bottom Status & Quota Strip ---
        JPanel bottomBar = new JPanel(new BorderLayout(12, 0));
        bottomBar.setBorder(BorderFactory.createEmptyBorder(4, 2, 0, 2));
        this.statusLabel = new JLabel("Ready");
        this.statusLabel.putClientProperty("html.disable", Boolean.TRUE);
        RateLimitState initialQuota = RateLimitState.unknown();
        this.quotaLabel = new JLabel(initialQuota.summaryText());
        this.quotaLabel.setToolTipText(initialQuota.tooltipText());
        this.quotaLabel.putClientProperty("html.disable", Boolean.TRUE);
        bottomBar.add(statusLabel, BorderLayout.WEST);
        bottomBar.add(quotaLabel, BorderLayout.EAST);

        add(topPanel, BorderLayout.NORTH);
        add(splitPane, BorderLayout.CENTER);
        add(bottomBar, BorderLayout.SOUTH);

        wireEvents();
        applyModeGuidance(selectedMode(), false);
        updateFilterVisibility();
        revalidateInputs();
        loadInitialHistory();
    }

    /**
     * Entry point called from Right-Click Context Menu or in-table pivots.
     */
    public void triggerLookupFromExternal(LookupMode mode, String normalizedTarget) {
        SwingUtilities.invokeLater(() -> {
            singleModeRadio.setSelected(true);
            singlePanel.setVisible(true);
            batchPanel.setVisible(false);
            modeCombo.setSelectedItem(mode);
            singleTargetField.setText(normalizedTarget);
            apexFilterField.setText("");
            tldFilterField.setText("");
            applyModeGuidance(mode, false);
            updateFilterVisibility();

            if (mode == LookupMode.SUBDOMAINS) {
                ValidationResult v = validator.validateForMode(normalizedTarget, LookupMode.SUBDOMAINS);
                if (v.isValid() && !v.isApexDomain()) {
                    subExactRadio.setSelected(true);
                } else {
                    subApexRadio.setSelected(true);
                }
            }
            revalidateInputs();
            executeLookup(false);
        });
    }

    public void shutdown() {
        statusRefreshExecutor.shutdownNow();
    }

    private void wireEvents() {
        DocumentListener revalidator = new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                revalidateInputs();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                revalidateInputs();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                revalidateInputs();
            }
        };

        singleTargetField.getDocument().addDocumentListener(revalidator);
        batchTargetArea.getDocument().addDocumentListener(revalidator);
        apexFilterField.getDocument().addDocumentListener(revalidator);
        tldFilterField.getDocument().addDocumentListener(revalidator);

        modeCombo.addActionListener(e -> {
            LookupMode mode = selectedMode();
            applyModeGuidance(mode, true);
            updateFilterVisibility();
            revalidateInputs();
            if (activeRun == null) {
                resultsPanel.setDisplayMode(mode);
            }
        });

        singleModeRadio.addActionListener(e -> {
            singlePanel.setVisible(true);
            batchPanel.setVisible(false);
            revalidateInputs();
            revalidate();
        });

        batchModeRadio.addActionListener(e -> {
            singlePanel.setVisible(false);
            batchPanel.setVisible(true);
            if (batchTargetArea.getText().isBlank()) {
                batchTargetArea.setText(selectedMode().defaultPrefill());
            }
            revalidateInputs();
            revalidate();
        });

        singleTargetField.addActionListener(e -> {
            if (lookupBtn.isEnabled()) {
                executeLookup(false);
            }
        });

        lookupBtn.addActionListener(e -> executeLookup(false));
        forceRefreshBtn.addActionListener(e -> executeLookup(true));
        nextPageBtn.addActionListener(e -> executeNextPage());
        bulkCsvBtn.addActionListener(e -> executeBulkCsv());
        cancelBtn.addActionListener(e -> coordinator.cancelCurrent());
    }

    /**
     * Updates the placeholder, helper hint, and default prefill when the lookup type changes.
     * Replaces the input only if it is empty or still holds another mode's example.
     */
    private void applyModeGuidance(LookupMode mode, boolean swapDefaultPrefill) {
        singleTargetField.setPlaceholder(mode.inputPlaceholder());
        singleTargetField.setToolTipText(mode.helperHint());
        helperHintLabel.setText(mode.helperHint());

        if (swapDefaultPrefill) {
            String cur = singleTargetField.getText();
            if (cur == null || cur.isBlank() || LookupMode.isDefaultPrefill(cur)) {
                singleTargetField.setText(mode.defaultPrefill());
            }
            String batchCur = batchTargetArea.getText();
            if (batchCur != null && LookupMode.isDefaultPrefill(batchCur)) {
                batchTargetArea.setText(mode.defaultPrefill());
            }
        }
    }

    private void updateFilterVisibility() {
        LookupMode mode = selectedMode();
        boolean showApex = (mode == LookupMode.RDNS || mode == LookupMode.CNAME);
        boolean showTld = (mode == LookupMode.RDNS);
        apexFilterLabel.setVisible(showApex);
        apexFilterField.setVisible(showApex);
        tldFilterLabel.setVisible(showTld);
        tldFilterField.setVisible(showTld);
        filterPanel.setVisible(showApex || showTld);
    }

    private void revalidateInputs() {
        boolean busy = coordinator.isBusy();
        LookupMode mode = selectedMode();

        String filterError = validateOptionalFilters(mode);

        if (singleModeRadio.isSelected()) {
            String raw = singleTargetField.getText();
            ValidationResult res = validator.validateForMode(raw, mode);

            if (mode == LookupMode.SUBDOMAINS && res.isValid() && !res.isApexDomain()) {
                subApexRadio.setText("Apex (" + res.apexDomain() + ")");
                subExactRadio.setText("Exact (" + res.normalizedTarget() + ")");
                subdomainScopePanel.setVisible(true);
            } else {
                subdomainScopePanel.setVisible(false);
            }

            if (!res.isValid()) {
                String shortReason = shortenReason(res.reason());
                validationBadge.setText(shortReason.isEmpty() ? "Invalid" : "Invalid — " + shortReason);
                validationBadge.setToolTipText(res.reason());
                setActionButtons(false, false, false, busy);
            } else if (filterError != null) {
                validationBadge.setText("Invalid — " + shortenReason(filterError));
                validationBadge.setToolTipText(filterError);
                setActionButtons(false, false, false, busy);
            } else {
                validationBadge.setText("");
                validationBadge.setToolTipText(null);
                setActionButtons(!busy, !busy, !busy, busy);
            }
        } else {
            subdomainScopePanel.setVisible(false);
            BatchParseResult batch = parseBatchTargets(mode);
            if (filterError != null) {
                validationBadge.setText("Invalid — " + shortenReason(filterError));
                validationBadge.setToolTipText(filterError);
                setActionButtons(false, false, false, busy);
            } else if (batch.validTargets.isEmpty()) {
                validationBadge.setText("Invalid — no valid targets");
                validationBadge.setToolTipText("Enter at least one valid target for " + mode.displayName());
                setActionButtons(false, false, false, busy);
            } else if (batch.validTargets.size() > ExtensionSettings.MAX_BATCH_TARGETS) {
                validationBadge.setText("Invalid — " + batch.validTargets.size() + " targets (max " + ExtensionSettings.MAX_BATCH_TARGETS + ")");
                validationBadge.setToolTipText("A batch holds at most " + ExtensionSettings.MAX_BATCH_TARGETS + " targets");
                setActionButtons(false, false, false, busy);
            } else {
                String msg = batch.invalidCount == 0
                        ? String.format("%d / %d targets", batch.validTargets.size(), ExtensionSettings.MAX_BATCH_TARGETS)
                        : String.format("%d valid, %d invalid skipped", batch.validTargets.size(), batch.invalidCount);
                validationBadge.setText(msg);
                validationBadge.setToolTipText("Runs one target at a time");
                setActionButtons(!busy, !busy, false, busy);
            }
        }
        nextPageBtn.setEnabled(!busy && activeRun != null && activeRun.hasNextPage());
    }

    private static String shortenReason(String reason) {
        if (reason == null || reason.isBlank()) {
            return "";
        }
        return reason.length() <= 55 ? reason : reason.substring(0, 52) + "...";
    }

    private void setActionButtons(boolean lookup, boolean forceRefresh, boolean bulkCsv, boolean busy) {
        lookupBtn.setEnabled(lookup);
        forceRefreshBtn.setEnabled(forceRefresh);
        bulkCsvBtn.setEnabled(bulkCsv);
        cancelBtn.setEnabled(busy);
    }

    private String validateOptionalFilters(LookupMode mode) {
        if (mode == LookupMode.RDNS || mode == LookupMode.CNAME) {
            ValidationResult apexRes = validator.validateOptionalApexFilter(apexFilterField.getText());
            if (!apexRes.isValid()) {
                return apexRes.reason();
            }
        }
        if (mode == LookupMode.RDNS) {
            try {
                validator.parseAndValidateTlds(tldFilterField.getText());
            } catch (IllegalArgumentException e) {
                return e.getMessage();
            }
        }
        return null;
    }

    private void executeLookup(boolean forceRefresh) {
        LookupMode mode = selectedMode();
        if (validateOptionalFilters(mode) != null) {
            revalidateInputs();
            return;
        }
        ExtensionSettings settings = settingsManager.snapshot();
        String apexFilter = (mode == LookupMode.RDNS || mode == LookupMode.CNAME)
                ? normalizedOptionalApex()
                : "";
        List<String> tlds = (mode == LookupMode.RDNS)
                ? validator.parseAndValidateTlds(tldFilterField.getText())
                : Collections.emptyList();

        if (singleModeRadio.isSelected()) {
            ValidationResult res = validator.validateForMode(singleTargetField.getText(), mode);
            if (!res.isValid()) {
                logger.warn("Blocked invalid " + mode.displayName() + " target: \"" + singleTargetField.getText() + "\" (" + res.reason() + ")");
                revalidateInputs();
                return;
            }
            String effectiveTarget = res.normalizedTarget();
            if (mode == LookupMode.SUBDOMAINS && !res.isApexDomain() && subApexRadio.isSelected()) {
                effectiveTarget = res.apexDomain();
            }
            LookupQuery query = new LookupQuery(mode, effectiveTarget, "", settings.pageLimit(), apexFilter, tlds);
            coordinator.submitSingleLookup(query, forceRefresh, createCallbacks(false));
        } else {
            BatchParseResult batch = parseBatchTargets(mode);
            if (batch.validTargets.isEmpty() || batch.validTargets.size() > ExtensionSettings.MAX_BATCH_TARGETS) {
                revalidateInputs();
                return;
            }
            for (String invalidLine : batch.invalidSamples) {
                logger.warn("Skipped invalid batch target (" + mode.displayName() + "): \"" + invalidLine + "\"");
            }
            coordinator.submitBatchLookup(mode, batch.validTargets, apexFilter, tlds, forceRefresh, createCallbacks(true));
        }
        revalidateInputs();
    }

    private void executeNextPage() {
        if (activeRun == null || !activeRun.hasNextPage()) {
            return;
        }
        coordinator.submitNextPage(activeRun, createCallbacks(false));
        revalidateInputs();
    }

    private void executeBulkCsv() {
        if (!singleModeRadio.isSelected()) {
            return;
        }
        LookupMode mode = selectedMode();
        ValidationResult res = validator.validateForMode(singleTargetField.getText(), mode);
        if (!res.isValid() || validateOptionalFilters(mode) != null) {
            revalidateInputs();
            return;
        }
        String effectiveTarget = (mode == LookupMode.SUBDOMAINS && !res.isApexDomain() && subApexRadio.isSelected())
                ? res.apexDomain()
                : res.normalizedTarget();

        ExtensionSettings settings = settingsManager.snapshot();
        Optional<BulkCsvDialog.Selection> choice = BulkCsvDialog.showDialog(
                suiteFrame(),
                mode,
                effectiveTarget,
                settings.bulkCsvLimit(),
                api.userInterface()::applyThemeToComponent
        );
        if (choice.isEmpty()) {
            return;
        }

        String apexFilter = (mode == LookupMode.RDNS || mode == LookupMode.CNAME) ? normalizedOptionalApex() : "";
        List<String> tlds = (mode == LookupMode.RDNS)
                ? validator.parseAndValidateTlds(tldFilterField.getText())
                : Collections.emptyList();

        LookupQuery query = new LookupQuery(mode, effectiveTarget, "", settings.pageLimit(), apexFilter, tlds);
        BulkCsvDialog.Selection sel = choice.get();
        coordinator.submitBulkCsvDownload(query, sel.recordCap(), sel.hideHeader(), sel.destinationFile(), createCallbacks(false));
        revalidateInputs();
    }

    private LookupCoordinator.RunCallbacks createCallbacks(boolean batchMode) {
        return new LookupCoordinator.RunCallbacks() {
            @Override
            public void onStatus(String statusMessage) {
                SwingUtilities.invokeLater(() -> statusLabel.setText(statusMessage));
            }

            @Override
            public void onRateLimitUpdate(RateLimitState state) {
                if (state != null) {
                    SwingUtilities.invokeLater(() -> {
                        quotaLabel.setText(state.summaryText());
                        quotaLabel.setToolTipText(state.tooltipText());
                    });
                }
            }

            @Override
            public void onRunCompleted(LookupRun run) {
                SwingUtilities.invokeLater(() -> {
                    // Mark unseen if the IP.THC.ORG tab is not currently visible (e.g., right-click from Proxy/Target/Repeater)
                    // or if this result arrived as part of a multi-target batch run.
                    if (!isShowing() || batchMode) {
                        run.setUnseen(true);
                        historyRepository.addOrUpdateRun(run);
                    }
                    activeRun = run;
                    resultsPanel.setRecords(run.getMode(), run.getRecords(), Collections.emptyMap());
                    progressLabel.setText(run.progressSummary());
                    statusLabel.setText("Finished " + run.getMode().displayName() + " for " + run.getTarget()
                            + " (" + Plural.of(run.getRecords().size(), "row") + ").");
                    historyPanel.setRuns(historyRepository.listRuns(), run.getId());
                    revalidateInputs();
                    refreshBurpStatusesAsync();
                });
            }

            @Override
            public void onBatchCompleted(int succeeded, int failed, boolean cancelled) {
                SwingUtilities.invokeLater(() -> {
                    String prefix = cancelled ? "Batch cancelled" : "Batch completed";
                    statusLabel.setText(String.format("%s: %d succeeded, %d failed.", prefix, succeeded, failed));
                    revalidateInputs();
                });
            }

            @Override
            public void onBulkCsvCompleted(ThcApiClient.BulkCsvResult result) {
                SwingUtilities.invokeLater(() -> {
                    String msg = String.format("Saved %s (%d bytes) to %s",
                            Plural.of(result.dataRowCount(), "row"), result.bytesWritten(), result.destinationFile());
                    statusLabel.setText(msg);
                    JOptionPane.showMessageDialog(
                            suiteFrame(),
                            msg,
                            "Bulk CSV Export Complete",
                            JOptionPane.INFORMATION_MESSAGE
                    );
                });
            }

            @Override
            public void onError(String message) {
                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText("Error: " + message);
                    revalidateInputs();
                });
            }

            @Override
            public void onFinished() {
                SwingUtilities.invokeLater(() -> revalidateInputs());
            }
        };
    }

    private void loadInitialHistory() {
        List<LookupRun> runs = historyRepository.listRuns();
        if (!runs.isEmpty()) {
            LookupRun latest = runs.get(0);
            historyPanel.setRuns(runs, latest.getId());
            displayHistoricalRun(latest);
        }
    }

    private void onHistoryRunClicked(LookupRun run) {
        if (run == null) {
            return;
        }
        if (run.isUnseen()) {
            run.setUnseen(false);
            historyRepository.markSeen(run.getId());
            historyPanel.setRuns(historyRepository.listRuns(), run.getId());
        }
        displayHistoricalRun(run);
    }

    private void markAllHistoryRead() {
        if (historyRepository.markAllSeen()) {
            String activeId = activeRun == null ? null : activeRun.getId();
            historyPanel.setRuns(historyRepository.listRuns(), activeId);
            statusLabel.setText("Marked all history entries as read.");
        }
    }

    private void displayHistoricalRun(LookupRun run) {
        this.activeRun = run;
        resultsPanel.setRecords(run.getMode(), run.getRecords(), Collections.emptyMap());
        progressLabel.setText(run.progressSummary());
        statusLabel.setText("Loaded " + run.getMode().displayName() + " from history: " + run.getTarget());
        revalidateInputs();
        refreshBurpStatusesAsync();
    }

    private void clearHistory() {
        historyRepository.clear();
        activeRun = null;
        historyPanel.setRuns(Collections.emptyList(), null);
        resultsPanel.setRecords(selectedMode(), Collections.emptyList(), Collections.emptyMap());
        progressLabel.setText("");
        statusLabel.setText("History cleared.");
        revalidateInputs();
    }

    private void refreshBurpStatusesAsync() {
        refreshBurpStatusesAsync(false);
    }

    private void refreshBurpStatusesAsync(boolean forceSiteMapRefresh) {
        List<LookupRecord> snapshotRecords = resultsPanel.getAllRecords();
        if (snapshotRecords.isEmpty()) {
            return;
        }
        statusRefreshExecutor.submit(() -> {
            try {
                Set<String> siteMapHosts = burpIntegration.snapshotSiteMapHosts(forceSiteMapRefresh);
                Map<String, BurpIntegrationService.BurpStatus> map = new HashMap<>();
                for (LookupRecord r : snapshotRecords) {
                    String dom = r.domain().toLowerCase(Locale.ROOT);
                    if (!dom.isEmpty() && !map.containsKey(dom)) {
                        map.put(dom, burpIntegration.computeStatus(dom, siteMapHosts));
                    }
                }
                SwingUtilities.invokeLater(() -> resultsPanel.updateBurpStatuses(map));
            } catch (Throwable t) {
                logger.error("Failed refreshing Burp Scope/Site Map status column", t);
            }
        });
    }

    private String normalizedOptionalApex() {
        ValidationResult res = validator.validateOptionalApexFilter(apexFilterField.getText());
        return res.isValid() && res.normalizedTarget() != null ? res.normalizedTarget() : "";
    }

    private LookupMode selectedMode() {
        LookupMode m = (LookupMode) modeCombo.getSelectedItem();
        return m == null ? LookupMode.SUBDOMAINS : m;
    }

    private void setStatusText(String msg) {
        SwingUtilities.invokeLater(() -> statusLabel.setText(msg));
    }

    private Frame suiteFrame() {
        return api.userInterface().swingUtils().suiteFrame();
    }

    private record BatchParseResult(List<String> validTargets, int invalidCount, List<String> invalidSamples) {
    }

    private BatchParseResult parseBatchTargets(LookupMode mode) {
        String text = batchTargetArea.getText();
        if (text == null || text.isBlank()) {
            return new BatchParseResult(Collections.emptyList(), 0, Collections.emptyList());
        }
        Set<String> valid = new LinkedHashSet<>();
        List<String> invalidSamples = new ArrayList<>();
        int invalidCount = 0;

        String[] lines = text.split("\\R");
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            ValidationResult res = validator.validateForMode(trimmed, mode);
            if (res.isValid()) {
                valid.add(res.normalizedTarget());
            } else {
                invalidCount++;
                if (invalidSamples.size() < 5) {
                    invalidSamples.add(trimmed);
                }
            }
        }
        return new BatchParseResult(new ArrayList<>(valid), invalidCount, invalidSamples);
    }
}
