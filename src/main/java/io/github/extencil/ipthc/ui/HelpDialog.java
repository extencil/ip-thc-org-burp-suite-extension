package io.github.extencil.ipthc.ui;

import io.github.extencil.ipthc.config.ExtensionSettings;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.util.function.Consumer;

/**
 * In-Burp quick guide dialog opened by the "? Help" button.
 */
public final class HelpDialog extends JDialog {

    private static final String GUIDE_TEXT = """
            Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG (v%s)
            ====================================================================

            WHAT IT DOES
            Queries the IP.THC.ORG database (6B+ indexed domains from
            The Hacker's Choice; no account or API key needed) from inside Burp.
            Lookups run only when you trigger them.

            1. LOOKUP MODES
            - Subdomains: find subdomains under a domain, sub-zone, or
              multi-label suffix (e.g. microsoft.com, cloud.google.com, net.br).
            - Reverse DNS (rDNS): find domains hosted on an IPv4 address,
              IPv4 CIDR (/8, /16, /24), or IPv6 address (e.g. 1.1.1.1, 8.8.8.0/24).
            - Reverse CNAME: find domains whose CNAME points to a target host
              (e.g. hashnode.network, github.io). Useful for SaaS mapping and
              subdomain takeover checks.

            2. QUICK START
            - Tab: pick a Lookup Type, use the pre-filled example or type your
              target, and press Enter or click Lookup. Switch to Batch to run
              up to 25 targets sequentially.
            - Context menu: right-click a request in Proxy History, Site Map,
              Target, or Repeater, or highlight a domain or IP in an HTTP editor,
              then open Extensions > Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG.
            - Unread history: lookups finished while you are on another tab, or
              in a batch run, appear in Lookup History with an orange dot and
              bold text until clicked.

            3. WORKING WITH RESULTS
            - Filter: type in the Filter box to search across all columns.
            - Columns: click "Columns" to show or hide extra columns (Country,
              City, Burp Status, Last Seen, etc.) or reset to mode defaults.
            - Right-click rows: pivot to a new lookup, copy or export results
              (TXT, CSV, JSON, JSONL), add hosts to Target Scope, or send them
              to Repeater.
            - Paging and Bulk CSV: click "Load Next Page" for the next JSON
              page, or "Bulk CSV Export..." to save up to 50,000 rows straight
              to a .csv file.

            4. VALIDATION AND RATE LIMITS
            - Private, loopback, and reserved IPs, unsupported CIDR masks,
              single-label TLDs, and local or nonexistent TLDs (.local,
              .internal, localhost, etc.) are blocked offline.
            - IP.THC.ORG provides a 250-token burst with a 0.5 tokens/sec
              refill (1 token per JSON page; 3 tokens per Bulk CSV download).
              The extension paces requests at <= 0.5 req/s, caches results for
              15 minutes by default, and pauses automatically when quota is low.

            5. SETTINGS AND LOGS
            - Settings: Settings > Extensions > Subdomains, CNAMEs & rDNS Lookup by IP.THC.ORG
            - Logs: Extensions > Installed > Output / Errors (enable DEBUG in
              Settings when troubleshooting).

            CREDITS
            - Extension: extencil (https://github.com/extencil/ip-thc-org-burp-suite-extension)
            - Datasets: The Hacker's Choice (https://ip.thc.org)
            """.formatted(ExtensionSettings.EXTENSION_VERSION);

    private HelpDialog(Frame owner, Consumer<JDialog> themeApplier) {
        super(owner, "Quick Guide — " + ExtensionSettings.EXTENSION_NAME, true);
        setLayout(new BorderLayout(8, 8));

        JTextArea textArea = new JTextArea(GUIDE_TEXT);
        textArea.setEditable(false);
        textArea.setLineWrap(true);
        textArea.setWrapStyleWord(true);
        textArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        textArea.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
        textArea.setCaretPosition(0);

        JScrollPane scroll = new JScrollPane(textArea);
        scroll.setPreferredSize(new Dimension(680, 500));

        JPanel footer = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 8));
        JButton closeBtn = new JButton("Close");
        closeBtn.addActionListener(e -> dispose());
        footer.add(closeBtn);

        add(scroll, BorderLayout.CENTER);
        add(footer, BorderLayout.SOUTH);

        if (themeApplier != null) {
            themeApplier.accept(this);
        }
        pack();
        setLocationRelativeTo(owner);
    }

    public static void showDialog(Frame owner, Consumer<JDialog> themeApplier) {
        HelpDialog dialog = new HelpDialog(owner, themeApplier);
        dialog.setVisible(true);
    }
}
