package io.github.extencil.ipthc.ui;

import io.github.extencil.ipthc.service.LookupRun;

import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.border.TitledBorder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumnModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.Frame;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridLayout;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Left sidebar displaying persisted lookup history in 3 clean columns
 * (Target, Type, Lookup Time) with messenger-style unread indicators
 * (orange dot + bold text) for unseen lookups triggered from another Burp tab
 * or batch run, clearing immediately when clicked.
 */
public final class HistoryListPanel extends JPanel {

    private static final Color UNSEEN_DOT_COLOR = new Color(0xFF, 0x66, 0x33);

    private static final Icon UNSEEN_DOT_ICON = new Icon() {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(UNSEEN_DOT_COLOR);
                g2.fillOval(x + 1, y + 1, 8, 8);
            } finally {
                g2.dispose();
            }
        }

        @Override
        public int getIconWidth() {
            return 10;
        }

        @Override
        public int getIconHeight() {
            return 10;
        }
    };

    private final HistoryTableModel tableModel = new HistoryTableModel();
    private final JTable historyTable;
    private final TitledBorder titledBorder;
    private final JButton markAllReadBtn;
    private final JButton clearBtn;
    private boolean suppressSelectionEvent = false;

    public HistoryListPanel(
            Supplier<Frame> parentFrameSupplier,
            Consumer<LookupRun> onRunClicked,
            Runnable onMarkAllRead,
            Runnable onClearHistory) {
        super(new BorderLayout(0, 6));
        this.titledBorder = BorderFactory.createTitledBorder("Lookup History");
        setBorder(titledBorder);

        this.historyTable = new JTable(tableModel) {
            @Override
            public void updateUI() {
                super.updateUI();
                installRenderers();
            }
        };
        this.historyTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        this.historyTable.setFillsViewportHeight(true);
        this.historyTable.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        this.historyTable.getTableHeader().setReorderingAllowed(false);
        this.historyTable.setRowHeight(22);

        configureColumnWidths();
        installRenderers();

        // Selection change -> open run and clear its unseen badge
        this.historyTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || suppressSelectionEvent) {
                return;
            }
            int row = historyTable.getSelectedRow();
            LookupRun selected = tableModel.getRunAt(row);
            if (selected != null) {
                onRunClicked.accept(selected);
            }
        });

        // Mouse click -> also handles clicking an already-selected unseen row (e.g. row 0 after context-menu run)
        this.historyTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                int row = historyTable.rowAtPoint(e.getPoint());
                LookupRun clicked = tableModel.getRunAt(row);
                if (clicked != null && clicked.isUnseen()) {
                    onRunClicked.accept(clicked);
                }
            }
        });

        JPanel footerButtons = new JPanel(new GridLayout(1, 2, 6, 0));
        this.markAllReadBtn = new JButton("Mark All Read");
        this.markAllReadBtn.setEnabled(false);
        this.markAllReadBtn.addActionListener(e -> onMarkAllRead.run());

        this.clearBtn = new JButton("Clear History");
        this.clearBtn.addActionListener(e -> {
            if (tableModel.getRowCount() == 0) {
                return;
            }
            int choice = JOptionPane.showConfirmDialog(
                    parentFrameSupplier.get(),
                    "Clear lookup history?",
                    "Clear History",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.WARNING_MESSAGE
            );
            if (choice == JOptionPane.YES_OPTION) {
                onClearHistory.run();
            }
        });

        footerButtons.add(markAllReadBtn);
        footerButtons.add(clearBtn);

        add(new JScrollPane(historyTable), BorderLayout.CENTER);
        add(footerButtons, BorderLayout.SOUTH);
    }

    public void setRuns(List<LookupRun> runs, String selectRunId) {
        suppressSelectionEvent = true;
        try {
            tableModel.setRuns(runs);
            updateUnseenHeaderAndButtons(runs);
            int selectIdx = -1;
            for (int i = 0; i < tableModel.getRowCount(); i++) {
                LookupRun r = tableModel.getRunAt(i);
                if (selectRunId != null && r != null && selectRunId.equals(r.getId())) {
                    selectIdx = i;
                    break;
                }
            }
            if (selectIdx >= 0) {
                historyTable.setRowSelectionInterval(selectIdx, selectIdx);
                historyTable.scrollRectToVisible(historyTable.getCellRect(selectIdx, 0, true));
            } else {
                historyTable.clearSelection();
            }
        } finally {
            suppressSelectionEvent = false;
        }
    }

    private void updateUnseenHeaderAndButtons(List<LookupRun> runs) {
        int unseen = 0;
        if (runs != null) {
            for (LookupRun r : runs) {
                if (r.isUnseen()) {
                    unseen++;
                }
            }
        }
        titledBorder.setTitle(unseen > 0 ? ("Lookup History (" + unseen + " new)") : "Lookup History");
        markAllReadBtn.setEnabled(unseen > 0);
        clearBtn.setEnabled(runs != null && !runs.isEmpty());
        repaint();
    }

    private void configureColumnWidths() {
        TableColumnModel tcm = historyTable.getColumnModel();
        if (tcm.getColumnCount() >= 3) {
            tcm.getColumn(0).setPreferredWidth(140);
            tcm.getColumn(0).setMinWidth(75);
            tcm.getColumn(1).setPreferredWidth(52);
            tcm.getColumn(1).setMinWidth(44);
            tcm.getColumn(1).setMaxWidth(70);
            tcm.getColumn(2).setPreferredWidth(135);
            tcm.getColumn(2).setMinWidth(95);
        }
    }

    private void installRenderers() {
        if (historyTable == null) {
            return;
        }
        DefaultTableCellRenderer renderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(
                    JTable tbl, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
                JLabel lbl = (JLabel) super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
                lbl.putClientProperty("html.disable", Boolean.TRUE);
                LookupRun run = tableModel.getRunAt(row);
                boolean unseen = run != null && run.isUnseen();

                lbl.setFont(lbl.getFont().deriveFont(unseen ? Font.BOLD : Font.PLAIN));
                lbl.setHorizontalAlignment(column == 1 ? SwingConstants.CENTER : SwingConstants.LEFT);
                lbl.setIcon(column == 0 && unseen ? UNSEEN_DOT_ICON : null);
                lbl.setIconTextGap(6);

                if (run != null) {
                    String prefix = unseen ? "[NEW] " : "";
                    lbl.setToolTipText(prefix + run.getMode().displayName() + " — " + run.getTarget()
                            + " (" + run.progressSummary() + ") @ " + run.isoLookupTime());
                } else {
                    lbl.setToolTipText(null);
                }
                return lbl;
            }
        };
        historyTable.setDefaultRenderer(String.class, renderer);
    }

    public static final class HistoryTableModel extends AbstractTableModel {

        public static final String[] COLUMNS = {"Target", "Type", "Lookup Time"};

        private List<LookupRun> runs = new ArrayList<>();

        public void setRuns(List<LookupRun> newRuns) {
            this.runs = newRuns == null ? new ArrayList<>() : new ArrayList<>(newRuns);
            fireTableDataChanged();
        }

        public LookupRun getRunAt(int row) {
            if (row < 0 || row >= runs.size()) {
                return null;
            }
            return runs.get(row);
        }

        @Override
        public int getRowCount() {
            return runs.size();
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
            LookupRun run = runs.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> run.getTarget();
                case 1 -> run.shortModeTag();
                case 2 -> run.isoLookupTime();
                default -> "";
            };
        }
    }
}
