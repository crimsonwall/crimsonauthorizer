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

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.Timer;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule;
import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;
import com.crimsonwall.crimsonauthorizer.InterceptionFilterRule;
import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;

/** Settings tab: filters, detector rules, header stripping and full-site testing. */
public final class SettingsPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private final transient ExtensionCrimsonAutorize extension;
    private final FilterRulesPanel filterRulesPanel = new FilterRulesPanel();
    private final DetectorRulesPanel unauthDetectorRulesPanel = new DetectorRulesPanel();
    private final AccessMatrixPanel accessMatrixPanel = new AccessMatrixPanel();
    private final JCheckBox useAndLogicCheckBox = new JCheckBox(
            Constant.messages.getString("crimsonautorize.options.useAndLogic"));
    private final JTextArea authHeadersArea = new JTextArea(5, 30);
    private final JTextArea authHeaderRegexArea = new JTextArea(5, 30);
    private final JLabel validationStatusLabel = new JLabel(" ");

    // Full test controls
    private final JLabel scopeLabel = new JLabel();
    private final JLabel siteTreeLabel = new JLabel();
    private final JButton testInScopeButton = new JButton(
            Constant.messages.getString("crimsonautorize.fulltest.button.scope"));
    private final JButton testAllButton = new JButton(
            Constant.messages.getString("crimsonautorize.fulltest.button"));
    private final JButton cancelFullTestButton = new JButton(
            Constant.messages.getString("crimsonautorize.fulltest.progress.cancel"));
    private final JProgressBar progressBar = new JProgressBar(0, 100);
    private final JLabel progressLabel = new JLabel(" ");
    private final Timer progressTimer;
    private boolean progressTimerRunning = false;

    public SettingsPanel(ExtensionCrimsonAutorize extension) {
        this.extension = extension;
        setLayout(new BorderLayout(5, 5));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab(Constant.messages.getString("crimsonautorize.tab.filters"), createFiltersTab());
        tabs.addTab(Constant.messages.getString("crimsonautorize.tab.detectors"), createDetectorsTab());
        tabs.addTab(Constant.messages.getString("crimsonautorize.tab.headersToStrip"), createHeadersTab());
        tabs.addTab(Constant.messages.getString("crimsonautorize.tab.matrix"), accessMatrixPanel);
        tabs.addTab(Constant.messages.getString("crimsonautorize.tab.fulltest"), createFullTestTab());
        add(tabs, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new BorderLayout(5, 5));
        JLabel note = new JLabel(Constant.messages.getString("crimsonautorize.settings.note"));
        note.setForeground(javax.swing.UIManager.getColor("Label.disabledForeground"));
        note.setBorder(BorderFactory.createEmptyBorder(0, 5, 0, 5));
        bottom.add(note, BorderLayout.WEST);
        JPanel bottomActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 5));
        JButton saveButton = new JButton(Constant.messages.getString("crimsonautorize.settings.save"));
        saveButton.addActionListener(e -> saveSettings());
        bottomActions.add(validationStatusLabel);
        bottomActions.add(saveButton);
        bottom.add(bottomActions, BorderLayout.EAST);
        add(bottom, BorderLayout.SOUTH);

        progressTimer = new Timer(250, e -> updateProgressUi());
        loadFromOptions();
    }

    private JPanel createFiltersTab() {
        JPanel panel = new JPanel(new BorderLayout(5, 5));
        panel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        JLabel hint = new JLabel(Constant.messages.getString("crimsonautorize.filters.hint"));
        panel.add(hint, BorderLayout.NORTH);
        panel.add(filterRulesPanel, BorderLayout.CENTER);
        return panel;
    }

    private JPanel createDetectorsTab() {
        JPanel panel = new JPanel(new BorderLayout(5, 5));
        panel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        JPanel top = new JPanel(new BorderLayout(5, 5));
        JPanel topRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 5));
        topRow.add(new JLabel(Constant.messages.getString("crimsonautorize.detector.unauthLabel")));
        topRow.add(useAndLogicCheckBox);
        useAndLogicCheckBox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.useAndLogic"));
        top.add(topRow, BorderLayout.NORTH);
        top.add(new JLabel(Constant.messages.getString("crimsonautorize.detector.unauthHelp")),
                BorderLayout.SOUTH);
        panel.add(top, BorderLayout.NORTH);
        panel.add(unauthDetectorRulesPanel, BorderLayout.CENTER);
        return panel;
    }

    private JPanel createHeadersTab() {
        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.anchor = GridBagConstraints.WEST;

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 2;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        panel.add(new JLabel(Constant.messages.getString(
                "crimsonautorize.options.headersToStrip.help")), gbc);

        gbc.gridy = 1;
        gbc.gridwidth = 1;
        panel.add(new JLabel(Constant.messages.getString(
                "crimsonautorize.options.headersToStrip.exact")), gbc);
        gbc.gridx = 1;
        panel.add(new JLabel(Constant.messages.getString(
                "crimsonautorize.options.headersToStrip.regex")), gbc);

        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.fill = GridBagConstraints.BOTH;
        gbc.weighty = 1;
        authHeadersArea.setToolTipText(Constant.messages.getString("crimsonautorize.options.tooltip.exactHeaders"));
        panel.add(new JScrollPane(authHeadersArea), gbc);

        gbc.gridx = 1;
        authHeaderRegexArea.setToolTipText(Constant.messages.getString("crimsonautorize.options.tooltip.regexHeaders"));
        panel.add(new JScrollPane(authHeaderRegexArea), gbc);

        return panel;
    }

    private JPanel createFullTestTab() {
        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(5, 5, 5, 5);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.gridx = 0;
        gbc.gridy = 0;

        gbc.weightx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        JLabel note = new JLabel(Constant.messages.getString("crimsonautorize.fulltest.note"));
        note.setBorder(BorderFactory.createEmptyBorder(0, 5, 8, 5));
        panel.add(note, gbc);
        gbc.gridy = 1;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(new JLabel(Constant.messages.getString("crimsonautorize.scope.label") + " "), gbc);
        gbc.gridx = 1;
        panel.add(scopeLabel, gbc);

        gbc.gridx = 0;
        gbc.gridy = 2;
        panel.add(new JLabel(Constant.messages.getString("crimsonautorize.fulltest.siteLabel") + " "), gbc);
        gbc.gridx = 1;
        panel.add(siteTreeLabel, gbc);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
        buttons.add(testInScopeButton);
        buttons.add(testAllButton);
        buttons.add(cancelFullTestButton);
        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 2;
        panel.add(buttons, gbc);

        gbc.gridy = 4;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        progressBar.setStringPainted(true);
        panel.add(progressBar, gbc);

        gbc.gridy = 5;
        panel.add(progressLabel, gbc);

        gbc.gridy = 6;
        gbc.weighty = 1;
        gbc.fill = GridBagConstraints.BOTH;
        panel.add(new JPanel(), gbc);

        testInScopeButton.setToolTipText(Constant.messages.getString("crimsonautorize.fulltest.tooltip.scope"));
        testAllButton.setToolTipText(Constant.messages.getString("crimsonautorize.fulltest.tooltip"));
        testInScopeButton.addActionListener(e -> promptAndStartFullTest(true));
        testAllButton.addActionListener(e -> promptAndStartFullTest(false));
        cancelFullTestButton.addActionListener(e -> extension.cancelFullTest());
        cancelFullTestButton.setEnabled(false);

        return panel;
    }

    public void refreshInfo() {
        updateSiteLabels();
        updateProgressUi();
    }

    // Shows the current scope and Site Tree. It must not call updateProgressUi().
    private void updateSiteLabels() {
        scopeLabel.setText(extension.getScopeDescription());
        siteTreeLabel.setText(extension.getSiteTreeSummary());
    }

    public void loadFromOptions() {
        CrimsonAutorizeOptions options = extension.getOptions();
        filterRulesPanel.setRules(options.getInterceptionFilterRules());
        unauthDetectorRulesPanel.setRules(options.getUnauthDetectorRules());
        accessMatrixPanel.setRules(options.getAccessMatrixRules());
        useAndLogicCheckBox.setSelected(options.isUseAndLogic());
        authHeadersArea.setText(String.join("\n", options.getAuthHeadersToStrip()));
        authHeaderRegexArea.setText(String.join("\n", options.getAuthHeaderRegexToStrip()));
        validationStatusLabel.setText(" ");
        refreshInfo();
    }

    private void saveSettings() {
        CrimsonAutorizeOptions options = extension.getOptions();
        List<InterceptionFilterRule> filters = filterRulesPanel.getRules();
        List<EnforcementDetectorRule> rules = unauthDetectorRulesPanel.getRules();

        // Validate regex patterns before saving
        List<String> invalid = new ArrayList<>();
        for (EnforcementDetectorRule rule : rules) {
            if (!rule.validateRegex()) {
                invalid.add(rule.getPattern());
            }
        }
        for (InterceptionFilterRule rule : filters) {
            if ((rule.getType() == InterceptionFilterRule.FilterType.URL_REGEX
                            || rule.getType() == InterceptionFilterRule.FilterType.URL_NOT_REGEX)
                    && rule.getCompiledRegex() == null) {
                invalid.add(rule.getPattern());
            }
        }
        if (!invalid.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.error.invalidRegex", invalid.get(0)),
                    Constant.messages.getString("crimsonautorize.tab.configuration"),
                    JOptionPane.ERROR_MESSAGE);
            return;
        }

        options.setInterceptionFilterRules(filters);
        options.setUnauthDetectorRules(rules);
        options.setUseAndLogic(useAndLogicCheckBox.isSelected());
        options.setAccessMatrixRules(accessMatrixPanel.getRules());
        options.setAuthHeadersToStrip(linesToList(authHeadersArea.getText()));
        options.setAuthHeaderRegexToStrip(linesToList(authHeaderRegexArea.getText()));
        com.crimsonwall.crimsonauthorizer.SessionValidator.clearCache();
        validationStatusLabel.setText(Constant.messages.getString("crimsonautorize.settings.saved"));
        refreshInfo();
    }

    private static List<String> linesToList(String text) {
        List<String> items = new ArrayList<>();
        if (text == null) {
            return items;
        }
        for (String line : text.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty()) {
                items.add(trimmed);
            }
        }
        return items;
    }

    /** Prompts and starts a full site tree test. Can be invoked from the Results toolbar too. */
    public void promptAndStartFullTest(boolean inScopeOnly) {
        refreshInfo();
        if (extension.isFullTestRunning()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.fulltest.error.alreadyRunning"),
                    Constant.messages.getString("crimsonautorize.fulltest.error.alreadyRunning.title"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        // Safe mode permits no request. Say so, and do not start.
        if (extension.isSafeModeActive()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.warning.safeMode"),
                    Constant.messages.getString("crimsonautorize.fulltest.dialog.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        // Without a scope, every request is rejected. Say so, and do not start.
        if (extension.isScopeMissing()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.fulltest.error.noScope"),
                    Constant.messages.getString("crimsonautorize.fulltest.dialog.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        List<HttpMessage> messages = com.crimsonwall.crimsonauthorizer.SiteTreeUtils.getAllMessages(false);
        if (!messages.isEmpty()
                && (extension.getOptions().isProbeSafeMethods()
                        || extension.getOptions().getIdEnumerationRadius() > 0)) {
            messages = com.crimsonwall.crimsonauthorizer.RequestVariantGenerator.generate(
                    messages,
                    extension.getOptions().isProbeSafeMethods(),
                    extension.getOptions().getIdEnumerationRadius());
        }
        if (messages.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.fulltest.error.noUrls"),
                    Constant.messages.getString("crimsonautorize.fulltest.dialog.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        FullTestDialog dialog = new FullTestDialog(this, messages, inScopeOnly, extension.getOptions());
        dialog.setVisible(true);
        List<HttpMessage> selected = dialog.getSelectedMessages();
        if (selected == null || selected.isEmpty()) {
            return;
        }
        extension.getOptions().setFullTestDelayMs(dialog.getDelayMs());
        int queued = extension.testMessages(
                selected,
                dialog.getDelayMs(),
                dialog.isSafeMethodsOnly(),
                dialog.isSkipLogoutPaths(),
                this::onFullTestComplete);
        if (queued > 0) {
            if (!progressTimerRunning) {
                progressTimerRunning = true;
                progressTimer.start();
            }
            updateProgressUi();
        } else {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.fulltest.error.startFailed"),
                    Constant.messages.getString("crimsonautorize.fulltest.dialog.title"),
                    JOptionPane.WARNING_MESSAGE);
        }
    }

    private void onFullTestComplete() {
        javax.swing.SwingUtilities.invokeLater(() -> {
            progressTimer.stop();
            progressTimerRunning = false;
            refreshInfo();
            progressLabel.setText(extension.isFullTestCancelled()
                    ? Constant.messages.getString(
                            "crimsonautorize.fulltest.status.cancelled",
                            String.valueOf(extension.getFullTestCompleted()),
                            String.valueOf(extension.getFullTestTotal()))
                    : Constant.messages.getString(
                            "crimsonautorize.fulltest.status.complete",
                            String.valueOf(extension.getFullTestCompleted())));
        });
    }

    private void updateProgressUi() {
        boolean running = extension.isFullTestRunning();
        int progress = extension.getFullTestProgress();
        int completed = extension.getFullTestCompleted();
        int total = extension.getFullTestTotal();
        testInScopeButton.setEnabled(!running);
        testAllButton.setEnabled(!running);
        cancelFullTestButton.setEnabled(running);
        progressBar.setValue(progress);
        progressBar.setString(progress + "%");
        if (running) {
            progressLabel.setText(Constant.messages.getString(
                    "crimsonautorize.fulltest.progress.label",
                    String.valueOf(completed),
                    String.valueOf(total)));
        } else if (!progressTimerRunning && progress == 0) {
            progressLabel.setText(" ");
        }
        if (!running && progressTimerRunning) {
            progressTimer.stop();
            progressTimerRunning = false;
            // The test stopped now. The Site Tree can be different.
            updateSiteLabels();
        }
    }
}
