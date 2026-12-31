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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonauthorizer.AuthCredentials;
import com.crimsonwall.crimsonauthorizer.AuthorizationResult;
import com.crimsonwall.crimsonauthorizer.EnforcementStatus;
import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;
import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;
import java.awt.Component;
import java.awt.Container;
import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.swing.JCheckBox;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.utils.I18N;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Builds all panels and menus without a window, as ZAP desktop does at start. */
// A recursion in the UI can run without an end. The time limit makes the test fail then.
@Timeout(30)
class PanelBuildTest {

    @TempDir static File home;

    @BeforeAll
    static void prepare() throws Exception {
        System.setProperty("java.awt.headless", "true");
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonautorize",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonauthorizer.resources.Messages", Locale.ENGLISH));
        // The message viewer saves its layout. Keep that file in a temporary folder.
        ZapXmlConfiguration viewerConfig = new ZapXmlConfiguration();
        viewerConfig.setFileName(new File(home, "crimson-viewer.xml").getAbsolutePath());
        Field field = HttpMessageViewer.class.getDeclaredField("cachedConfig");
        field.setAccessible(true);
        field.set(null, viewerConfig);
    }

    private static CrimsonAutorizeOptions options() {
        CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
        options.load(new ZapXmlConfiguration());
        return options;
    }

    private static ExtensionCrimsonAutorize extension(CrimsonAutorizeOptions options)
            throws Exception {
        ExtensionCrimsonAutorize extension = new ExtensionCrimsonAutorize();
        Field field = ExtensionCrimsonAutorize.class.getDeclaredField("options");
        field.setAccessible(true);
        field.set(extension, options);
        return extension;
    }

    private static <T> void find(Container root, Class<T> type, List<T> found) {
        for (Component child : root.getComponents()) {
            if (type.isInstance(child)) {
                found.add(type.cast(child));
            }
            if (child instanceof Container) {
                find((Container) child, type, found);
            }
        }
    }

    @Test
    void allPanelsAndMenusCanBeBuilt() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        CrimsonAutorizeOptions options = options();
                        ExtensionCrimsonAutorize extension = extension(options);
                        assertNotNull(extension.getMainPanel());
                        extension.getMainPanel().loadFromOptions();
                        // ZAP shows HTML in a plain JLabel as text.
                        assertEquals(
                                List.of(), LayoutCheck.literalHtml(extension.getMainPanel()));
                        options.getOptionsPanel().initParam(null);
                        options.getOptionsPanel().validateParam(null);
                        options.getOptionsPanel().saveParam(null);
                        assertNotNull(new PopupMenuSendToCrimson(extension));
                        assertNotNull(new PopupMenuAddUserFromRequest(extension));
                        assertNotNull(new DetectorRulesPanel());
                        assertNotNull(new MatchReplacePanel());
                        assertNotNull(new FilterRulesPanel());
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                });
    }

    @Test
    void resultsCanBeShownUpdatedAndCleared() throws Exception {
        HttpMessage message =
                new HttpMessage(
                        "GET https://crimsonwall.com/x HTTP/1.1\r\nHost: crimsonwall.com\r\n\r\n",
                        new byte[0],
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                        "{\"owner\":\"CW-admin\"}".getBytes(StandardCharsets.UTF_8));
        AuthorizationResult result =
                new AuthorizationResult(1, "GET", "https://crimsonwall.com/x", message, 20);
        result.setUnauthenticatedMessage(message);
        result.setUnauthenticatedStatus(EnforcementStatus.BYPASSED);
        result.addUserResult(
                new AuthorizationResult.UserTestResult(
                        "crimson-low", message, EnforcementStatus.BYPASSED, 20, 200));
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        CrimsonAutorizeOptions options = options();
                        options.addUser(new AuthCredentials("crimson-low"));
                        CrimsonAutorizePanel panel = extension(options).getMainPanel();
                        panel.loadFromOptions();
                        panel.addResult(result);
                        panel.updateResult(result);
                        panel.refreshUsersTab();
                        assertEquals(1, panel.getTableModel().getRowCount());
                        panel.clearTable();
                        panel.setResults(List.of(result));
                        assertEquals(1, panel.getTableModel().getRowCount());
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                });
    }

    @Test
    void settingsTabShowsTheStoredOptionsAfterTheyLoad() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        // ZAP builds the panel first and loads the options after that.
                        CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
                        ExtensionCrimsonAutorize extension = extension(options);
                        CrimsonAutorizePanel panel = extension.getMainPanel();
                        ZapXmlConfiguration stored = new ZapXmlConfiguration();
                        stored.setProperty("crimsonautorize.useAndLogic", true);
                        options.load(stored);
                        extension.optionsLoaded();
                        List<JCheckBox> boxes = new ArrayList<>();
                        find(panel, JCheckBox.class, boxes);
                        String label =
                                Constant.messages.getString("crimsonautorize.options.useAndLogic");
                        assertTrue(
                                boxes.stream()
                                        .anyMatch(
                                                b -> label.equals(b.getText()) && b.isSelected()));
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                });
    }
}
