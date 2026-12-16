package io.github.extencil.ipthc.ui;

import javax.swing.JTextField;
import javax.swing.UIManager;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.RenderingHints;

/**
 * Theme-aware JTextField that renders subtle placeholder text whenever empty
 * (compatible with Burp Suite Light and Dark FlatLaf themes).
 */
public final class PlaceholderTextField extends JTextField {

    private String placeholder = "";

    public PlaceholderTextField() {
        super();
    }

    public PlaceholderTextField(int columns) {
        super(columns);
    }

    public void setPlaceholder(String placeholder) {
        this.placeholder = placeholder == null ? "" : placeholder;
        repaint();
    }

    public String getPlaceholder() {
        return placeholder;
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        if (placeholder.isEmpty() || !getText().isEmpty()) {
            return;
        }
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            Color fg = UIManager.getColor("TextField.placeholderForeground");
            if (fg == null) {
                Color base = getForeground();
                fg = new Color(base.getRed(), base.getGreen(), base.getBlue(), 120);
            }
            g2.setColor(fg);
            g2.setFont(getFont().deriveFont(Font.ITALIC));
            Insets insets = getInsets();
            FontMetrics fm = g2.getFontMetrics();
            int x = insets.left + 2;
            int y = (getHeight() - fm.getHeight()) / 2 + fm.getAscent();
            g2.drawString(placeholder, x, y);
        } finally {
            g2.dispose();
        }
    }
}
