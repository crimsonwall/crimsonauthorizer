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

import java.util.List;
import javax.swing.JOptionPane;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.view.messagecontainer.http.HttpMessageContainer;
import org.zaproxy.zap.view.popup.PopupMenuItemHttpMessageContainer;
import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;

/**
 * Popup menu item that sends selected HTTP messages from ZAP's History, Sites tree,
 * or other HTTP message containers to Crimson Authorizer for testing.
 *
 * <p>Extends {@link PopupMenuItemHttpMessageContainer} to properly integrate with ZAP's
 * popup menu system, automatically detecting {@link HttpMessageContainer} invokers
 * (History tab, Sites tree, Search results, etc.) and extracting selected messages.
 */
public class PopupMenuSendToCrimson extends PopupMenuItemHttpMessageContainer {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(PopupMenuSendToCrimson.class);

    private static final String MENU_TEXT = "Crimson Authorizer";
    private final transient ExtensionCrimsonAutorize extension;

    /**
     * Constructor for the popup menu item.
     *
     * @param extension The Crimson Authorizer extension instance.
     */
    public PopupMenuSendToCrimson(ExtensionCrimsonAutorize extension) {
        super(MENU_TEXT, true); // true = support multi-select
        this.extension = extension;
        setIcon(ExtensionCrimsonAutorize.getIcon());
    }

    @Override
    protected void performAction(HttpMessage msg) {
        if (extension == null || msg == null) {
            return;
        }

        // Ensure the message has a response before testing
        if (msg.getResponseHeader() == null || msg.getResponseHeader().isEmpty()) {
            JOptionPane.showMessageDialog(
                    View.getSingleton().getMainFrame(),
                    Constant.messages.getString("crimsonautorize.popup.noResponse"),
                    MENU_TEXT,
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        // The ZAP mode can refuse the request. Say so, and do not submit.
        if (extension.getModeRefusal(msg) != null) {
            JOptionPane.showMessageDialog(
                    View.getSingleton().getMainFrame(),
                    Constant.messages.getString("crimsonautorize.popup.modeBlocked"),
                    MENU_TEXT,
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        if (!ensureActive()) {
            return;
        }

        // Submit to thread pool (non-blocking on EDT)
        boolean submitted = extension.submitForTesting(msg);
        if (!submitted) {
            JOptionPane.showMessageDialog(
                    View.getSingleton().getMainFrame(),
                    Constant.messages.getString("crimsonautorize.popup.queueFull"),
                    MENU_TEXT,
                    JOptionPane.WARNING_MESSAGE);
        } else {
            extension.getMainPanel().setTabFocus();
        }
    }

    @Override
    protected void performActions(List<HttpMessage> messages) {
        if (extension == null || messages == null || messages.isEmpty()) {
            return;
        }

        // Check prerequisites once for batch operations
        if (!ensureActive()) {
            return;
        }

        int submitted = 0;
        int skipped = 0;

        for (HttpMessage msg : messages) {
            if (msg.getResponseHeader() == null || msg.getResponseHeader().isEmpty()) {
                skipped++;
                continue;
            }

            if (extension.submitForTesting(msg)) {
                submitted++;
            } else {
                skipped++;
            }
        }

        LOGGER.debug("Send to Crimson Authorizer: {} submitted, {} skipped", submitted, skipped);

        if (submitted > 0) {
            extension.getMainPanel().setTabFocus();
        }
        if (submitted == 0) {
            JOptionPane.showMessageDialog(
                    View.getSingleton().getMainFrame(),
                    Constant.messages.getString(
                            messages.stream().anyMatch(m -> extension.getModeRefusal(m) != null)
                                    ? "crimsonautorize.popup.modeBlocked"
                                    : "crimsonautorize.popup.allSkipped"),
                    MENU_TEXT,
                    JOptionPane.WARNING_MESSAGE);
        }
    }

    private boolean ensureActive() {
        if (extension.isActive()) {
            return true;
        }
        int choice = JOptionPane.showConfirmDialog(
                View.getSingleton().getMainFrame(),
                Constant.messages.getString("crimsonautorize.popup.startAndTest"),
                Constant.messages.getString("crimsonautorize.popup.startAndTest.title"),
                JOptionPane.YES_NO_OPTION,
                JOptionPane.QUESTION_MESSAGE);
        if (choice == JOptionPane.YES_OPTION) {
            extension.startTesting();
            return true;
        }
        return false;
    }

    @Override
    public boolean isSafe() {
        // This action sends requests and is therefore not inherently safe
        return false;
    }
}
