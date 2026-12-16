package io.github.extencil.ipthc.ui;

import burp.api.montoya.MontoyaApi;
import io.github.extencil.ipthc.api.LookupMode;
import io.github.extencil.ipthc.logging.ExtensionLogger;
import io.github.extencil.ipthc.service.BurpIntegrationService;
import io.github.extencil.ipthc.service.ExportService;
import io.github.extencil.ipthc.service.LookupRecord;
import io.github.extencil.ipthc.validation.DomainValidator;
import io.github.extencil.ipthc.validation.IpAddressValidator;
import io.github.extencil.ipthc.validation.TargetValidator;
import io.github.extencil.ipthc.validation.ValidationResult;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableColumnModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Interactive results table with mode-aware default visible columns, a Columns toggle menu,
 * live filtering, safe copy/export, in-extension pivots, Add to Burp Target Scope,
 * Send to Repeater, and wildcard/underscore safeguards.
 */
public final class ResultsTablePanel extends JPanel {

    // Model column indices matching ResultsTableModel.COLUMNS
    public static final int COL_DOMAIN = 0;
    public static final int COL_BURP_STATUS = 1;
    public static final int COL_APEX = 2;
    public static final int COL_TLD = 3;
    public static final int COL_IP = 4;
    public static final int COL_ASN = 5;
    public static final int COL_ORG = 6;
    public static final int COL_COUNTRY = 7;
    public static final int COL_CITY = 8;
    public static final int COL_LAST_SEEN = 9;

    private static final int[] PREFERRED_WIDTHS = {
            280, // Domain
            115, // Burp Status
            165, // Apex Domain
            65,  // TLD
            125, // IP Address
            80,  // ASN
            200, // Organization
            70,  // Country
            120, // City
            105  // Last Seen
    };

    private final ResultsTableModel model;
    private final JTable table;
    private final TableRowSorter<ResultsTableModel> sorter;
    private final PlaceholderTextField filterField;
    private final JLabel countLabel;

    private final MontoyaApi montoyaApi;
    private final TargetValidator validator;
    private final BurpIntegrationService burpIntegration;
    private final ExecutorService backgroundExecutor;
    private final BiConsumer<LookupMode, String> pivotHandler;
    private final Runnable refreshBurpStatusHandler;
    private final Consumer<String> statusNotifier;
    private final ExtensionLogger logger;

    private final Map<LookupMode, Set<Integer>> visibleColumnsByMode = new EnumMap<>(LookupMode.class);
    private final List<TableColumn> allColumns = new ArrayList<>();
    private LookupMode currentMode = LookupMode.SUBDOMAINS;

    public ResultsTablePanel(
            MontoyaApi montoyaApi,
            TargetValidator validator,
            BurpIntegrationService burpIntegration,
            ExecutorService backgroundExecutor,
            BiConsumer<LookupMode, String> pivotHandler,
            Runnable refreshBurpStatusHandler,
            Consumer<String> statusNotifier,
            ExtensionLogger logger) {
        super(new BorderLayout(0, 6));
        this.montoyaApi = montoyaApi;
        this.validator = validator;
        this.burpIntegration = burpIntegration;
        this.backgroundExecutor = backgroundExecutor;
        this.pivotHandler = pivotHandler;
        this.refreshBurpStatusHandler = refreshBurpStatusHandler;
        this.statusNotifier = statusNotifier;
        this.logger = logger;

        for (LookupMode m : LookupMode.values()) {
            visibleColumnsByMode.put(m, new LinkedHashSet<>(defaultVisibleColumnsFor(m)));
        }

        this.model = new ResultsTableModel();
        this.table = new JTable(model) {
            @Override
            public void updateUI() {
                super.updateUI();
                setDefaultRenderer(String.class, createSafeRenderer());
            }
        };
        this.table.setAutoCreateRowSorter(false);
        this.sorter = new TableRowSorter<>(model);
        this.table.setRowSorter(sorter);
        this.table.setFillsViewportHeight(true);
        this.table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        this.table.setDefaultRenderer(String.class, createSafeRenderer());

        // Capture all TableColumn objects once with thoughtful preferred widths
        TableColumnModel tcm = this.table.getColumnModel();
        for (int i = 0; i < tcm.getColumnCount(); i++) {
            TableColumn col = tcm.getColumn(i);
            col.setPreferredWidth(PREFERRED_WIDTHS[i]);
            col.setMinWidth(45);
            allColumns.add(col);
        }
        applyVisibleColumns(currentMode);

        // Two-part spacious toolbar: Filter bar on left (guaranteed wide) + crisp actions on right
        JPanel toolbar = new JPanel(new BorderLayout(8, 4));
        toolbar.setBorder(BorderFactory.createEmptyBorder(2, 0, 2, 0));

        JPanel filterPanel = new JPanel(new BorderLayout(6, 0));
        filterPanel.add(new JLabel("Filter:"), BorderLayout.WEST);
        this.filterField = new PlaceholderTextField();
        this.filterField.setPlaceholder("Type to filter results...");
        this.filterField.setPreferredSize(new Dimension(220, 26));
        this.filterField.setMinimumSize(new Dimension(140, 26));
        this.filterField.setToolTipText("Filter rows by domain, apex, TLD, IP, ASN, organization, country, city, last seen, or Burp status");
        filterPanel.add(this.filterField, BorderLayout.CENTER);
        this.countLabel = new JLabel("0 rows");
        filterPanel.add(this.countLabel, BorderLayout.EAST);

        JPanel actionsPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 0));
        JButton columnsBtn = new JButton("Columns \u25BE");
        columnsBtn.setToolTipText("Show or hide table columns");
        columnsBtn.addActionListener(e -> showColumnsPopup(columnsBtn));

        JButton copyBtn = new JButton("Copy Domains");
        copyBtn.addActionListener(e -> copyDomains(getTargetRecordsOrAll()));

        JButton exportBtn = new JButton("Export...");
        exportBtn.addActionListener(e -> exportWithDialog(getTargetRecordsOrAll()));

        JButton refreshStatusBtn = new JButton("Burp Status");
        refreshStatusBtn.setToolTipText("Show and refresh Burp Target Scope / Site Map status column");
        refreshStatusBtn.addActionListener(e -> {
            visibleColumnsByMode.get(currentMode).add(COL_BURP_STATUS);
            applyVisibleColumns(currentMode);
            refreshBurpStatusHandler.run();
        });

        actionsPanel.add(columnsBtn);
        actionsPanel.add(copyBtn);
        actionsPanel.add(exportBtn);
        actionsPanel.add(refreshStatusBtn);

        toolbar.add(filterPanel, BorderLayout.CENTER);
        toolbar.add(actionsPanel, BorderLayout.EAST);

        add(toolbar, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);

        wireFilter();
        wirePopupMenu();
    }

    /**
     * Clean, high-signal default columns per lookup mode (keeping noisy/empty columns hidden by default).
     */
    public static List<Integer> defaultVisibleColumnsFor(LookupMode mode) {
        if (mode == null) {
            return List.of(COL_DOMAIN, COL_APEX, COL_TLD, COL_LAST_SEEN);
        }
        return switch (mode) {
            case SUBDOMAINS -> List.of(COL_DOMAIN, COL_APEX, COL_TLD, COL_LAST_SEEN);
            case RDNS -> List.of(COL_DOMAIN, COL_APEX, COL_TLD, COL_IP, COL_ASN, COL_ORG);
            case CNAME -> List.of(COL_DOMAIN, COL_APEX, COL_TLD);
        };
    }

    public void setDisplayMode(LookupMode mode) {
        if (mode != null && mode != currentMode) {
            this.currentMode = mode;
            applyVisibleColumns(mode);
        }
    }

    public void setRecords(LookupMode mode, List<LookupRecord> records, Map<String, BurpIntegrationService.BurpStatus> statuses) {
        if (mode != null) {
            this.currentMode = mode;
            applyVisibleColumns(mode);
        }
        model.setRecords(records, statuses);
        updateRowCountLabel();
    }

    public void updateBurpStatuses(Map<String, BurpIntegrationService.BurpStatus> statuses) {
        model.updateBurpStatuses(statuses);
    }

    public List<LookupRecord> getAllRecords() {
        return model.getAllRecords();
    }

    private void applyVisibleColumns(LookupMode mode) {
        Set<Integer> visible = visibleColumnsByMode.getOrDefault(mode, new LinkedHashSet<>(defaultVisibleColumnsFor(mode)));
        TableColumnModel tcm = table.getColumnModel();
        while (tcm.getColumnCount() > 0) {
            tcm.removeColumn(tcm.getColumn(0));
        }
        for (int i = 0; i < allColumns.size(); i++) {
            if (visible.contains(i)) {
                TableColumn col = allColumns.get(i);
                col.setPreferredWidth(PREFERRED_WIDTHS[i]);
                tcm.addColumn(col);
            }
        }
    }

    private void showColumnsPopup(JButton anchor) {
        JPopupMenu popup = new JPopupMenu();
        Set<Integer> visible = visibleColumnsByMode.get(currentMode);
        for (int i = 0; i < ResultsTableModel.COLUMNS.length; i++) {
            final int colIdx = i;
            JCheckBoxMenuItem item = new JCheckBoxMenuItem(ResultsTableModel.COLUMNS[i], visible.contains(colIdx));
            if (colIdx == COL_DOMAIN) {
                item.setEnabled(false); // Domain column stays pinned
            } else {
                item.addActionListener(e -> {
                    if (item.isSelected()) {
                        visible.add(colIdx);
                        if (colIdx == COL_BURP_STATUS) {
                            refreshBurpStatusHandler.run();
                        }
                    } else {
                        visible.remove(colIdx);
                    }
                    applyVisibleColumns(currentMode);
                });
            }
            popup.add(item);
        }
        popup.addSeparator();
        JMenuItem resetItem = new JMenuItem("Reset to " + currentMode.displayName() + " Defaults");
        resetItem.addActionListener(e -> {
            visibleColumnsByMode.put(currentMode, new LinkedHashSet<>(defaultVisibleColumnsFor(currentMode)));
            applyVisibleColumns(currentMode);
        });
        popup.add(resetItem);
        popup.show(anchor, 0, anchor.getHeight());
    }

    private static DefaultTableCellRenderer createSafeRenderer() {
        return new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable tbl, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
                JLabel lbl = (JLabel) super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
                lbl.putClientProperty("html.disable", Boolean.TRUE);
                return lbl;
            }
        };
    }

    private void wireFilter() {
        filterField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                applyFilter();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                applyFilter();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                applyFilter();
            }
        });
    }

    private void applyFilter() {
        String text = filterField.getText();
        if (text == null || text.isBlank()) {
            sorter.setRowFilter(null);
        } else {
            String needle = text.trim().toLowerCase(Locale.ROOT);
            sorter.setRowFilter(new RowFilter<>() {
                @Override
                public boolean include(Entry<? extends ResultsTableModel, ? extends Integer> entry) {
                    for (int c = 0; c < entry.getValueCount(); c++) {
                        String val = entry.getStringValue(c);
                        if (val != null && val.toLowerCase(Locale.ROOT).contains(needle)) {
                            return true;
                        }
                    }
                    return false;
                }
            });
        }
        updateRowCountLabel();
    }

    private void updateRowCountLabel() {
        int total = model.getRowCount();
        int visible = table.getRowCount();
        if (visible == total) {
            countLabel.setText(Plural.of(total, "row"));
        } else {
            countLabel.setText(visible + " / " + Plural.of(total, "row"));
        }
    }

    private void wirePopupMenu() {
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                maybeShowPopup(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                maybeShowPopup(e);
            }

            private void maybeShowPopup(MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                int row = table.rowAtPoint(e.getPoint());
                if (row >= 0 && !table.isRowSelected(row)) {
                    table.setRowSelectionInterval(row, row);
                }
                JPopupMenu menu = buildContextMenu();
                menu.show(e.getComponent(), e.getX(), e.getY());
            }
        });
    }

    private JPopupMenu buildContextMenu() {
        JPopupMenu menu = new JPopupMenu();
        List<LookupRecord> selected = getSelectedRecords();
        List<LookupRecord> effective = selected.isEmpty() ? getVisibleRecords() : selected;
        LookupRecord primary = selected.isEmpty() ? null : selected.get(0);

        if (primary != null) {
            String domain = primary.domain();
            boolean wildcard = DomainValidator.isWildcardDomain(domain);
            boolean underscore = DomainValidator.hasUnderscoreLabel(domain);
            String apex = primary.apexDomain().isBlank()
                    ? validator.domainValidator().extractApexFromResultDomain(domain)
                    : primary.apexDomain();

            JMenu pivotMenu = new JMenu("Pivot");
            pivotMenu.putClientProperty("html.disable", Boolean.TRUE);

            if (!apex.isBlank()) {
                JMenuItem subApex = safeMenuItem("Lookup Subdomains (Apex: " + apex + ")");
                subApex.addActionListener(e -> pivotHandler.accept(LookupMode.SUBDOMAINS, apex));
                pivotMenu.add(subApex);
            } else {
                pivotMenu.add(disabledMenuItem("Lookup Subdomains (Invalid)"));
            }

            if (wildcard) {
                pivotMenu.add(disabledMenuItem("Lookup Subdomains Exact (Invalid — wildcard)"));
                pivotMenu.add(disabledMenuItem("Lookup Reverse CNAMEs (Invalid — wildcard)"));
            } else if (!underscore) {
                ValidationResult domVal = validator.validateForMode(domain, LookupMode.CNAME);
                if (domVal.isValid()) {
                    if (!domVal.normalizedTarget().equals(apex)) {
                        JMenuItem subExact = safeMenuItem("Lookup Subdomains (Exact: " + domVal.normalizedTarget() + ")");
                        subExact.addActionListener(e -> pivotHandler.accept(LookupMode.SUBDOMAINS, domVal.normalizedTarget()));
                        pivotMenu.add(subExact);
                    }
                    JMenuItem cnameItem = safeMenuItem("Lookup Reverse CNAMEs (" + domVal.normalizedTarget() + ")");
                    cnameItem.addActionListener(e -> pivotHandler.accept(LookupMode.CNAME, domVal.normalizedTarget()));
                    pivotMenu.add(cnameItem);
                } else {
                    pivotMenu.add(disabledMenuItem("Lookup Reverse CNAMEs (Invalid)"));
                }
            } else {
                pivotMenu.add(disabledMenuItem("Lookup Reverse CNAMEs (Invalid — DNS label)"));
            }

            if (!primary.ipAddress().isBlank()) {
                ValidationResult ipVal = IpAddressValidator.validate(primary.ipAddress());
                if (ipVal.isValid()) {
                    JMenuItem rdnsItem = safeMenuItem("Lookup Reverse DNS (" + ipVal.normalizedTarget() + ")");
                    rdnsItem.addActionListener(e -> pivotHandler.accept(LookupMode.RDNS, ipVal.normalizedTarget()));
                    pivotMenu.add(rdnsItem);
                } else {
                    pivotMenu.add(disabledMenuItem("Lookup Reverse DNS (Invalid)"));
                }
            } else {
                pivotMenu.add(disabledMenuItem("Lookup Reverse DNS (No IP in row)"));
            }
            menu.add(pivotMenu);

            List<LookupRecord> actionable = selected.stream()
                    .filter(r -> validator.domainValidator().isHttpActionableHost(r.domain()))
                    .toList();

            menu.addSeparator();
            if (actionable.isEmpty()) {
                String why = wildcard ? "wildcard host" : (underscore ? "DNS service label" : "not an HTTP host");
                menu.add(disabledMenuItem("Add to Target Scope (skipped: " + why + ")"));
                menu.add(disabledMenuItem("Send to Repeater (skipped: " + why + ")"));
            } else {
                JMenuItem scopeHttps = safeMenuItem("Add to Target Scope (HTTPS) [" + actionable.size() + "]");
                scopeHttps.addActionListener(e -> addRecordsToScope(actionable, true));
                menu.add(scopeHttps);

                JMenuItem scopeHttp = safeMenuItem("Add to Target Scope (HTTP) [" + actionable.size() + "]");
                scopeHttp.addActionListener(e -> addRecordsToScope(actionable, false));
                menu.add(scopeHttp);

                JMenuItem repeaterHttps = safeMenuItem("Send to Repeater (HTTPS :443) [" + Math.min(actionable.size(), 10) + "]");
                repeaterHttps.addActionListener(e -> sendRecordsToRepeater(actionable, true));
                menu.add(repeaterHttps);

                JMenuItem repeaterHttp = safeMenuItem("Send to Repeater (HTTP :80) [" + Math.min(actionable.size(), 10) + "]");
                repeaterHttp.addActionListener(e -> sendRecordsToRepeater(actionable, false));
                menu.add(repeaterHttp);
            }
            menu.addSeparator();
        }

        String scopeLabel = selected.isEmpty() ? "All Visible" : ("Selected (" + selected.size() + ")");
        JMenu copyMenu = new JMenu("Copy " + scopeLabel);
        JMenuItem copyDom = safeMenuItem("Copy Domains (Plain Text)");
        copyDom.addActionListener(e -> copyDomains(effective));
        JMenuItem copyCsv = safeMenuItem("Copy Rows as CSV");
        copyCsv.addActionListener(e -> copyToClipboard(ExportService.formatCsv(effective), "CSV (" + effective.size() + " rows)"));
        JMenuItem copyJsonl = safeMenuItem("Copy Rows as JSONL");
        copyJsonl.addActionListener(e -> {
            try {
                copyToClipboard(ExportService.formatJsonLines(effective), "JSONL (" + effective.size() + " rows)");
            } catch (Exception ex) {
                logger.error("Failed to format JSONL for clipboard", ex);
            }
        });
        JMenuItem copyJson = safeMenuItem("Copy Rows as JSON");
        copyJson.addActionListener(e -> {
            try {
                copyToClipboard(ExportService.formatPrettyJson(effective), "JSON (" + effective.size() + " rows)");
            } catch (Exception ex) {
                logger.error("Failed to format JSON for clipboard", ex);
            }
        });
        copyMenu.add(copyDom);
        copyMenu.add(copyCsv);
        copyMenu.add(copyJsonl);
        copyMenu.add(copyJson);
        menu.add(copyMenu);

        JMenuItem exportItem = safeMenuItem("Export " + scopeLabel + " to File...");
        exportItem.addActionListener(e -> exportWithDialog(effective));
        menu.add(exportItem);

        return menu;
    }

    private void addRecordsToScope(List<LookupRecord> actionable, boolean https) {
        int added = 0;
        for (LookupRecord r : actionable) {
            if (burpIntegration.addToScope(r.domain(), https)) {
                added++;
            }
        }
        statusNotifier.accept("Added " + Plural.of(added, "host") + " to Target Scope (" + (https ? "HTTPS" : "HTTP") + ").");
        refreshBurpStatusHandler.run();
    }

    private void sendRecordsToRepeater(List<LookupRecord> actionable, boolean https) {
        int maxTabs = 10;
        int count = Math.min(actionable.size(), maxTabs);
        if (actionable.size() > maxTabs) {
            int choice = JOptionPane.showConfirmDialog(
                    montoyaApi.userInterface().swingUtils().suiteFrame(),
                    "Only the first " + maxTabs + " selected hosts will be sent to Repeater to avoid opening too many tabs. Continue?",
                    "Send to Repeater",
                    JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.INFORMATION_MESSAGE
            );
            if (choice != JOptionPane.OK_OPTION) {
                return;
            }
        }
        int sent = 0;
        for (int i = 0; i < count; i++) {
            if (burpIntegration.sendToRepeater(actionable.get(i).domain(), https)) {
                sent++;
            }
        }
        statusNotifier.accept("Sent " + Plural.of(sent, "host") + " to Repeater (" + (https ? "HTTPS :443" : "HTTP :80") + ").");
    }

    private void copyDomains(List<LookupRecord> records) {
        if (records.isEmpty()) {
            statusNotifier.accept("Nothing to copy.");
            return;
        }
        copyToClipboard(ExportService.formatDomainsPlainText(records), Plural.of(records.size(), "domain"));
    }

    private void copyToClipboard(String content, String label) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(content), null);
        statusNotifier.accept("Copied " + label + " to clipboard.");
    }

    private void exportWithDialog(List<LookupRecord> records) {
        if (records.isEmpty()) {
            statusNotifier.accept("No results to export.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export Results");
        FileNameExtensionFilter txtFilter = new FileNameExtensionFilter("Plain Text Domains (*.txt)", "txt");
        FileNameExtensionFilter csvFilter = new FileNameExtensionFilter("CSV (*.csv)", "csv");
        FileNameExtensionFilter jsonlFilter = new FileNameExtensionFilter("JSON Lines (*.jsonl)", "jsonl");
        FileNameExtensionFilter jsonFilter = new FileNameExtensionFilter("Pretty JSON (*.json)", "json");
        chooser.addChoosableFileFilter(txtFilter);
        chooser.addChoosableFileFilter(csvFilter);
        chooser.addChoosableFileFilter(jsonlFilter);
        chooser.addChoosableFileFilter(jsonFilter);
        chooser.setFileFilter(csvFilter);
        chooser.setSelectedFile(new File("ip-thc-results.csv"));

        int result = chooser.showSaveDialog(montoyaApi.userInterface().swingUtils().suiteFrame());
        if (result != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        String nameLower = file.getName().toLowerCase(Locale.ROOT);
        javax.swing.filechooser.FileFilter selectedFilter = chooser.getFileFilter();

        String ext;
        if (nameLower.endsWith(".txt")) {
            ext = "txt";
        } else if (nameLower.endsWith(".csv")) {
            ext = "csv";
        } else if (nameLower.endsWith(".jsonl")) {
            ext = "jsonl";
        } else if (nameLower.endsWith(".json")) {
            ext = "json";
        } else if (selectedFilter == txtFilter) {
            ext = "txt";
            file = new File(file.getParentFile(), file.getName() + ".txt");
        } else if (selectedFilter == jsonlFilter) {
            ext = "jsonl";
            file = new File(file.getParentFile(), file.getName() + ".jsonl");
        } else if (selectedFilter == jsonFilter) {
            ext = "json";
            file = new File(file.getParentFile(), file.getName() + ".json");
        } else {
            ext = "csv";
            file = new File(file.getParentFile(), file.getName() + ".csv");
        }

        final Path targetPath = file.toPath();
        final String format = ext;
        final List<LookupRecord> snapshot = List.copyOf(records);
        statusNotifier.accept("Exporting " + Plural.of(snapshot.size(), "row") + " to " + targetPath.getFileName() + "...");

        backgroundExecutor.submit(() -> {
            try {
                String content = switch (format) {
                    case "txt" -> ExportService.formatDomainsPlainText(snapshot);
                    case "jsonl" -> ExportService.formatJsonLines(snapshot);
                    case "json" -> ExportService.formatPrettyJson(snapshot);
                    default -> ExportService.formatCsv(snapshot);
                };
                ExportService.writeUtf8File(targetPath, content);
                logger.info("Exported " + Plural.of(snapshot.size(), "record") + " as " + format.toUpperCase(Locale.ROOT) + " to " + targetPath);
                SwingUtilities.invokeLater(() ->
                        statusNotifier.accept("Exported " + Plural.of(snapshot.size(), "row") + " to " + targetPath.getFileName()));
            } catch (Throwable ex) {
                logger.error("Export failed to " + targetPath, ex);
                String errMsg = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        montoyaApi.userInterface().swingUtils().suiteFrame(),
                        "Export failed: " + errMsg,
                        "Export Error",
                        JOptionPane.ERROR_MESSAGE
                ));
            }
        });
    }

    private List<LookupRecord> getSelectedRecords() {
        int[] viewRows = table.getSelectedRows();
        List<LookupRecord> out = new ArrayList<>(viewRows.length);
        for (int viewRow : viewRows) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            LookupRecord r = model.getRecordAt(modelRow);
            if (r != null) {
                out.add(r);
            }
        }
        return out;
    }

    private List<LookupRecord> getVisibleRecords() {
        int count = table.getRowCount();
        List<LookupRecord> out = new ArrayList<>(count);
        for (int viewRow = 0; viewRow < count; viewRow++) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            LookupRecord r = model.getRecordAt(modelRow);
            if (r != null) {
                out.add(r);
            }
        }
        return out;
    }

    private List<LookupRecord> getTargetRecordsOrAll() {
        List<LookupRecord> sel = getSelectedRecords();
        return sel.isEmpty() ? getVisibleRecords() : sel;
    }

    private static JMenuItem safeMenuItem(String label) {
        JMenuItem item = new JMenuItem(label);
        item.putClientProperty("html.disable", Boolean.TRUE);
        return item;
    }

    private static JMenuItem disabledMenuItem(String label) {
        JMenuItem item = safeMenuItem(label);
        item.setEnabled(false);
        return item;
    }
}
