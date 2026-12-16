package io.github.extencil.ipthc.ui;

import io.github.extencil.ipthc.api.LookupMode;
import io.github.extencil.ipthc.config.ExtensionSettings;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.SpinnerNumberModel;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Frame;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.nio.file.Path;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Confirms an IP.THC.ORG Bulk CSV download (`/api/v1/.../download`) before it starts.
 * Shows the 3-token cost and lets the user pick a record cap and destination .csv file,
 * streamed straight to disk.
 */
public final class BulkCsvDialog extends JDialog {

    public record Selection(int recordCap, boolean hideHeader, Path destinationFile) {
    }

    private Selection result;

    private BulkCsvDialog(
            Frame owner,
            LookupMode mode,
            String normalizedTarget,
            int defaultCap,
            Consumer<JDialog> themeApplier) {
        super(owner, "Bulk CSV Export", true);
        setLayout(new BorderLayout(10, 10));

        JPanel content = new JPanel(new GridBagLayout());
        content.setBorder(BorderFactory.createEmptyBorder(12, 14, 6, 14));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JLabel targetLabel = new JLabel("Target: " + normalizedTarget + " (" + mode.displayName() + ")");
        targetLabel.putClientProperty("html.disable", Boolean.TRUE);
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 2;
        content.add(targetLabel, gbc);

        JLabel costNotice = new JLabel("Costs 3 tokens. Saved straight to disk.");
        costNotice.putClientProperty("html.disable", Boolean.TRUE);
        gbc.gridy = 1;
        content.add(costNotice, gbc);

        gbc.gridy = 2;
        gbc.gridwidth = 1;
        content.add(new JLabel("Max records (1 - 50,000):"), gbc);

        int clampedDefault = Math.max(ExtensionSettings.MIN_BULK_CSV_LIMIT,
                Math.min(ExtensionSettings.MAX_BULK_CSV_LIMIT, defaultCap));
        JSpinner capSpinner = new JSpinner(new SpinnerNumberModel(
                clampedDefault,
                ExtensionSettings.MIN_BULK_CSV_LIMIT,
                ExtensionSettings.MAX_BULK_CSV_LIMIT,
                500
        ));
        gbc.gridx = 1;
        content.add(capSpinner, gbc);

        JCheckBox hideHeaderBox = new JCheckBox("Leave out column headers", false);
        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        content.add(hideHeaderBox, gbc);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 8));
        JButton cancelBtn = new JButton("Cancel");
        cancelBtn.addActionListener(e -> dispose());

        JButton proceedBtn = new JButton("Choose File and Download (3 tokens)...");
        proceedBtn.addActionListener(e -> {
            String safeName = normalizedTarget.replaceAll("[^a-zA-Z0-9._-]", "_");
            JFileChooser chooser = new JFileChooser();
            chooser.setDialogTitle("Save Bulk CSV");
            chooser.setFileFilter(new FileNameExtensionFilter("CSV Files (*.csv)", "csv"));
            chooser.setSelectedFile(new File("ip-thc-" + mode.name().toLowerCase() + "-" + safeName + ".csv"));
            if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                File f = chooser.getSelectedFile();
                if (!f.getName().toLowerCase().endsWith(".csv")) {
                    f = new File(f.getParentFile(), f.getName() + ".csv");
                }
                this.result = new Selection(
                        ((Number) capSpinner.getValue()).intValue(),
                        hideHeaderBox.isSelected(),
                        f.toPath()
                );
                dispose();
            }
        });

        buttons.add(cancelBtn);
        buttons.add(proceedBtn);

        add(content, BorderLayout.CENTER);
        add(buttons, BorderLayout.SOUTH);

        if (themeApplier != null) {
            themeApplier.accept(this);
        }
        pack();
        setResizable(false);
        setLocationRelativeTo(owner);
    }

    public static Optional<Selection> showDialog(
            Frame owner,
            LookupMode mode,
            String normalizedTarget,
            int defaultCap,
            Consumer<JDialog> themeApplier) {
        BulkCsvDialog dialog = new BulkCsvDialog(owner, mode, normalizedTarget, defaultCap, themeApplier);
        dialog.setVisible(true);
        return Optional.ofNullable(dialog.result);
    }
}
