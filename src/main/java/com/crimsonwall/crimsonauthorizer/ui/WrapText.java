/*
 * Crimson Authorizer - Automated Authorization Testing for OWASP ZAP.
 *
 * Renico Koen / crimsonwall.com / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonauthorizer.ui;

import java.awt.Dimension;
import javax.swing.UIManager;
import javax.swing.text.DefaultCaret;
import org.zaproxy.zap.utils.ZapLabel;

/**
 * A label that wraps its text to the width that it gets. It shows the text as plain text. ZAP shows
 * HTML in a JLabel as literal text, so long text must use this class.
 */
public class WrapText extends ZapLabel {

    private static final long serialVersionUID = 1L;

    /** The width that this label asks for. The layout can give it more. */
    private static final int ASKED_WIDTH = 200;

    public WrapText(String text) {
        super(text);
        // Do not scroll the page to this label when the text changes.
        ((DefaultCaret) getCaret()).setUpdatePolicy(DefaultCaret.NEVER_UPDATE);
        setLineWrap(true);
        setWrapStyleWord(true);
        setFocusable(false);
        setOpaque(false);
        // Align as a JLabel does. A BoxLayout page gets wider when alignments differ.
        setAlignmentX(LEFT_ALIGNMENT);
        setFont(UIManager.getFont("Label.font"));
    }

    @Override
    public Dimension getPreferredSize() {
        Dimension size = super.getPreferredSize();
        // Keep the asked width small. A wide text must not make the page wide.
        return new Dimension(Math.min(size.width, ASKED_WIDTH), size.height);
    }

    @Override
    public Dimension getMinimumSize() {
        return getPreferredSize();
    }

    @Override
    public void setBounds(int x, int y, int width, int height) {
        boolean widthChanged = width != getWidth();
        super.setBounds(x, y, width, height);
        if (widthChanged) {
            // The height depends on the width. Ask for a new layout.
            revalidate();
        }
    }
}
