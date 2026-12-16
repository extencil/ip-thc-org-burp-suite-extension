package io.github.extencil.ipthc.ui;

import io.github.extencil.ipthc.service.BurpIntegrationService;
import io.github.extencil.ipthc.service.LookupRecord;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Table model holding unified lookup records and asynchronously computed Burp Scope/Site Map status.
 */
public final class ResultsTableModel extends AbstractTableModel {

    public static final String[] COLUMNS = {
            "Domain",
            "Burp Status",
            "Apex Domain",
            "TLD",
            "IP Address",
            "ASN",
            "Organization",
            "Country",
            "City",
            "Last Seen"
    };

    private List<LookupRecord> records = new ArrayList<>();
    private Map<String, BurpIntegrationService.BurpStatus> statusByDomain = new HashMap<>();

    public void setRecords(List<LookupRecord> newRecords, Map<String, BurpIntegrationService.BurpStatus> statuses) {
        this.records = newRecords == null ? new ArrayList<>() : new ArrayList<>(newRecords);
        this.statusByDomain = statuses == null ? new HashMap<>() : new HashMap<>(statuses);
        fireTableDataChanged();
    }

    public void updateBurpStatuses(Map<String, BurpIntegrationService.BurpStatus> statuses) {
        this.statusByDomain = statuses == null ? new HashMap<>() : new HashMap<>(statuses);
        if (!records.isEmpty()) {
            fireTableRowsUpdated(0, records.size() - 1);
        }
    }

    public LookupRecord getRecordAt(int modelRow) {
        if (modelRow < 0 || modelRow >= records.size()) {
            return null;
        }
        return records.get(modelRow);
    }

    public List<LookupRecord> getAllRecords() {
        return Collections.unmodifiableList(records);
    }

    @Override
    public int getRowCount() {
        return records.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        return String.class;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        LookupRecord r = records.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> r.domain();
            case 1 -> statusLabelFor(r.domain());
            case 2 -> r.apexDomain();
            case 3 -> r.tld();
            case 4 -> r.ipAddress();
            case 5 -> r.asn();
            case 6 -> r.organization();
            case 7 -> r.country();
            case 8 -> r.city();
            case 9 -> r.lastSeenOn();
            default -> "";
        };
    }

    private String statusLabelFor(String domain) {
        if (domain == null || domain.isEmpty()) {
            return BurpIntegrationService.BurpStatus.NONE.label();
        }
        BurpIntegrationService.BurpStatus st = statusByDomain.get(domain.toLowerCase(Locale.ROOT));
        return st == null ? BurpIntegrationService.BurpStatus.NONE.label() : st.label();
    }
}
