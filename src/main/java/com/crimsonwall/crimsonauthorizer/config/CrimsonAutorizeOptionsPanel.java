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
package com.crimsonwall.crimsonauthorizer.config;

import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSlider;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.AbstractParamPanel;

/** Options panel for Crimson Authorizer global settings. */
public final class CrimsonAutorizeOptionsPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final transient CrimsonAutorizeOptions options;

    private JCheckBox skipNoContentCheckbox;
    private JCheckBox testUnauthenticatedCheckbox;
    private JCheckBox testRequesterCheckbox;
    private JCheckBox enableAlertsCheckbox;
    private JCheckBox onlyInScopeCheckbox;
    private JCheckBox safeMethodsOnlyCheckbox;
    private JCheckBox excludeLogoutPathsCheckbox;
    private JCheckBox replaceDynamicTokensCheckbox;
    private JCheckBox allowDestructiveCheckbox;
    private JCheckBox useZapUsersCheckbox;
    private JCheckBox probeSafeMethodsCheckbox;
    private JCheckBox useAndLogicCheckbox;
    private JTextField allowedHostsField;
    private JSpinner maxRequestsSpinner;
    private JSpinner idRadiusSpinner;
    private JCheckBox deduplicateRequestsCheckbox;
    private JCheckBox deduplicationIncludeBodyCheckbox;
    private JSpinner deduplicationWindowSpinner;
    private JSlider bodySimilarityThresholdSlider;
    private JLabel bodySimilarityThresholdValueLabel;
    private JTextArea bodyStripRegexesTextArea;
    private JTextArea authHeadersTextArea;
    private JTextArea authHeaderRegexTextArea;
    private JTextArea excludeExtensionsTextArea;
    private JTextField maxMessageSizeField;
    private JTextField maxResultsField;

    private transient Runnable onOptionsSaved;

    public CrimsonAutorizeOptionsPanel(CrimsonAutorizeOptions options) {
        this.options = options;
        initialize();
    }

    private void initialize() {
        setName(Constant.messages.getString("crimsonautorize.options.title"));
        setLayout(new BorderLayout());

        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.insets = new Insets(5, 5, 5, 5);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1.0;

        JLabel note = new JLabel(Constant.messages.getString("crimsonautorize.options.note"));
        note.setForeground(javax.swing.UIManager.getColor("Label.disabledForeground"));
        panel.add(note, gbc);
        gbc.gridy++;

        // --- Traffic capture / behaviour ---
        JPanel behaviourPanel = new JPanel(new GridBagLayout());
        behaviourPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.options.behaviour")));
        GridBagConstraints bgbc = new GridBagConstraints();
        bgbc.insets = new Insets(2, 5, 2, 5);
        bgbc.anchor = GridBagConstraints.WEST;
        bgbc.gridx = 0;
        bgbc.gridy = 0;

        skipNoContentCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.ignore304"));
        skipNoContentCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.skipNoContent"));
        behaviourPanel.add(skipNoContentCheckbox, bgbc);

        bgbc.gridy++;
        testUnauthenticatedCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.testUnauthenticated"));
        behaviourPanel.add(testUnauthenticatedCheckbox, bgbc);

        bgbc.gridy++;
        testRequesterCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.testRequester"));
        testRequesterCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.testRequester"));
        behaviourPanel.add(testRequesterCheckbox, bgbc);

        bgbc.gridy++;
        onlyInScopeCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.onlyInScope"));
        onlyInScopeCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.onlyInScope"));
        behaviourPanel.add(onlyInScopeCheckbox, bgbc);

        bgbc.gridy++;
        safeMethodsOnlyCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.safeMethodsOnly"));
        safeMethodsOnlyCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.safeMethodsOnly"));
        behaviourPanel.add(safeMethodsOnlyCheckbox, bgbc);

        bgbc.gridy++;
        excludeLogoutPathsCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.excludeLogoutPaths"));
        excludeLogoutPathsCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.excludeLogoutPaths"));
        behaviourPanel.add(excludeLogoutPathsCheckbox, bgbc);

        bgbc.gridy++;
        replaceDynamicTokensCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.replaceDynamicTokens"));
        replaceDynamicTokensCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.replaceDynamicTokens"));
        behaviourPanel.add(replaceDynamicTokensCheckbox, bgbc);

        bgbc.gridy++;
        allowDestructiveCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.allowDestructive"));
        allowDestructiveCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.allowDestructive"));
        behaviourPanel.add(allowDestructiveCheckbox, bgbc);

        bgbc.gridy++;
        useZapUsersCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.useZapUsers"));
        useZapUsersCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.useZapUsers"));
        behaviourPanel.add(useZapUsersCheckbox, bgbc);

        bgbc.gridy++;
        probeSafeMethodsCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.probeSafeMethods"));
        probeSafeMethodsCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.probeSafeMethods"));
        behaviourPanel.add(probeSafeMethodsCheckbox, bgbc);

        bgbc.gridy++;
        enableAlertsCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.enableAlerts"));
        enableAlertsCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.enableAlerts"));
        behaviourPanel.add(enableAlertsCheckbox, bgbc);

        bgbc.gridy++;
        useAndLogicCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.useAndLogic"));
        useAndLogicCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.useAndLogic"));
        behaviourPanel.add(useAndLogicCheckbox, bgbc);

        panel.add(behaviourPanel, gbc);

        // --- Deduplication ---
        gbc.gridy++;
        JPanel dedupPanel = new JPanel(new GridBagLayout());
        dedupPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.options.deduplication")));
        GridBagConstraints dgbc = new GridBagConstraints();
        dgbc.insets = new Insets(2, 5, 2, 5);
        dgbc.anchor = GridBagConstraints.WEST;

        dgbc.gridx = 0;
        dgbc.gridy = 0;
        dgbc.gridwidth = 2;
        deduplicateRequestsCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.deduplicateRequests"));
        deduplicateRequestsCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.deduplicateRequests"));
        dedupPanel.add(deduplicateRequestsCheckbox, dgbc);

        dgbc.gridy = 1;
        deduplicationIncludeBodyCheckbox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.deduplicationIncludeBody"));
        deduplicationIncludeBodyCheckbox.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.deduplicationIncludeBody"));
        dedupPanel.add(deduplicationIncludeBodyCheckbox, dgbc);

        dgbc.gridy = 2;
        dgbc.gridwidth = 1;
        dedupPanel.add(new JLabel(
                Constant.messages.getString("crimsonautorize.options.deduplicationWindowSeconds")), dgbc);

        dgbc.gridx = 1;
        dgbc.weightx = 1.0;
        dgbc.fill = GridBagConstraints.HORIZONTAL;
        deduplicationWindowSpinner = new JSpinner(new SpinnerNumberModel(5, 1, 60, 1));
        deduplicationWindowSpinner.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.deduplicationWindowMs"));
        dedupPanel.add(deduplicationWindowSpinner, dgbc);

        panel.add(dedupPanel, gbc);

        // --- Fuzzy Body Comparison ---
        gbc.gridy++;
        JPanel fuzzyPanel = new JPanel(new GridBagLayout());
        fuzzyPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.options.fuzzyComparison")));
        GridBagConstraints fgbc = new GridBagConstraints();
        fgbc.insets = new Insets(2, 5, 2, 5);
        fgbc.anchor = GridBagConstraints.WEST;
        fgbc.gridx = 0;
        fgbc.gridy = 0;
        fgbc.gridwidth = 2;
        fgbc.fill = GridBagConstraints.HORIZONTAL;
        fgbc.weightx = 1.0;

        JPanel thresholdHeader = new JPanel(new BorderLayout());
        thresholdHeader.add(new JLabel(
                Constant.messages.getString("crimsonautorize.options.similarityThreshold")),
                BorderLayout.WEST);
        bodySimilarityThresholdValueLabel = new JLabel("100%");
        thresholdHeader.add(bodySimilarityThresholdValueLabel, BorderLayout.EAST);
        fuzzyPanel.add(thresholdHeader, fgbc);

        fgbc.gridy = 1;
        bodySimilarityThresholdSlider = new JSlider(0, 100, 100);
        bodySimilarityThresholdSlider.setMajorTickSpacing(25);
        bodySimilarityThresholdSlider.setMinorTickSpacing(5);
        bodySimilarityThresholdSlider.setPaintTicks(true);
        bodySimilarityThresholdSlider.setPaintLabels(true);
        bodySimilarityThresholdSlider.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.similarityThreshold"));
        bodySimilarityThresholdSlider.addChangeListener(
                e -> bodySimilarityThresholdValueLabel.setText(
                        bodySimilarityThresholdSlider.getValue() + "%"));
        fuzzyPanel.add(bodySimilarityThresholdSlider, fgbc);

        fgbc.gridy = 2;
        fuzzyPanel.add(new JLabel(
                Constant.messages.getString("crimsonautorize.options.bodyStripRegexes")), fgbc);

        fgbc.gridy = 3;
        bodyStripRegexesTextArea = new JTextArea(3, 30);
        bodyStripRegexesTextArea.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.bodyStripRegexes"));
        fuzzyPanel.add(new JScrollPane(bodyStripRegexesTextArea), fgbc);

        panel.add(fuzzyPanel, gbc);

        // --- Auth header stripping ---
        gbc.gridy++;
        JPanel headersPanel = new JPanel(new GridBagLayout());
        headersPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.options.headersToStrip.title")));
        GridBagConstraints hgbc = new GridBagConstraints();
        hgbc.insets = new Insets(2, 5, 2, 5);
        hgbc.anchor = GridBagConstraints.WEST;
        hgbc.fill = GridBagConstraints.HORIZONTAL;
        hgbc.weightx = 1.0;
        hgbc.gridx = 0;
        hgbc.gridy = 0;
        hgbc.gridwidth = 2;

        hgbc.gridwidth = 1;
        headersPanel.add(new JLabel(
                Constant.messages.getString("crimsonautorize.options.headersToStrip.exact")), hgbc);
        hgbc.gridx = 1;
        hgbc.gridwidth = 1;
        headersPanel.add(new JLabel(
                Constant.messages.getString("crimsonautorize.options.headersToStrip.regex")), hgbc);

        hgbc.gridy = 1;
        hgbc.gridx = 0;
        hgbc.weightx = 1.0;
        authHeadersTextArea = new JTextArea(4, 18);
        authHeadersTextArea.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.exactHeaders"));
        headersPanel.add(new JScrollPane(authHeadersTextArea), hgbc);

        hgbc.gridx = 1;
        authHeaderRegexTextArea = new JTextArea(4, 18);
        authHeaderRegexTextArea.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.regexHeaders"));
        headersPanel.add(new JScrollPane(authHeaderRegexTextArea), hgbc);

        panel.add(headersPanel, gbc);

        // --- Limits ---
        gbc.gridy++;
        JPanel limitsPanel = new JPanel(new GridBagLayout());
        limitsPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.options.limits")));
        GridBagConstraints lgbc = new GridBagConstraints();
        lgbc.insets = new Insets(2, 5, 2, 5);
        lgbc.anchor = GridBagConstraints.WEST;

        lgbc.gridx = 0;
        lgbc.gridy = 0;
        limitsPanel.add(new JLabel(
                Constant.messages.getString("crimsonautorize.options.maxMessageSize")), lgbc);

        lgbc.gridx = 1;
        lgbc.weightx = 1.0;
        lgbc.fill = GridBagConstraints.HORIZONTAL;
        maxMessageSizeField = new JTextField(10);
        maxMessageSizeField.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.maxMessageSize"));
        limitsPanel.add(maxMessageSizeField, lgbc);

        lgbc.gridx = 0;
        lgbc.gridy = 1;
        lgbc.weightx = 0.0;
        limitsPanel.add(new JLabel(
                Constant.messages.getString("crimsonautorize.options.maxResults")), lgbc);

        lgbc.gridx = 1;
        lgbc.weightx = 1.0;
        maxResultsField = new JTextField(10);
        maxResultsField.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.tooltip.maxResults"));
        limitsPanel.add(maxResultsField, lgbc);

        lgbc.gridx = 0;
        lgbc.gridy = 2;
        lgbc.weightx = 0.0;
        lgbc.fill = GridBagConstraints.NONE;
        limitsPanel.add(new JLabel(Constant.messages.getString(
                "crimsonautorize.options.maxRequestsPerRun")), lgbc);
        lgbc.gridx = 1;
        lgbc.weightx = 1.0;
        lgbc.fill = GridBagConstraints.HORIZONTAL;
        maxRequestsSpinner = new JSpinner(new SpinnerNumberModel(1000, 0, 100000, 100));
        maxRequestsSpinner.setToolTipText(Constant.messages.getString(
                "crimsonautorize.options.tooltip.maxRequestsPerRun"));
        limitsPanel.add(maxRequestsSpinner, lgbc);

        lgbc.gridx = 0;
        lgbc.gridy = 3;
        lgbc.weightx = 0.0;
        lgbc.fill = GridBagConstraints.NONE;
        limitsPanel.add(new JLabel(Constant.messages.getString(
                "crimsonautorize.options.allowedHosts")), lgbc);
        lgbc.gridx = 1;
        lgbc.weightx = 1.0;
        lgbc.fill = GridBagConstraints.HORIZONTAL;
        allowedHostsField = new JTextField(15);
        allowedHostsField.setToolTipText(Constant.messages.getString(
                "crimsonautorize.options.tooltip.allowedHosts"));
        limitsPanel.add(allowedHostsField, lgbc);

        lgbc.gridx = 0;
        lgbc.gridy = 4;
        lgbc.weightx = 0.0;
        lgbc.fill = GridBagConstraints.NONE;
        limitsPanel.add(new JLabel(Constant.messages.getString(
                "crimsonautorize.options.idEnumerationRadius")), lgbc);
        lgbc.gridx = 1;
        lgbc.weightx = 1.0;
        lgbc.fill = GridBagConstraints.HORIZONTAL;
        idRadiusSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 5, 1));
        idRadiusSpinner.setToolTipText(Constant.messages.getString(
                "crimsonautorize.options.tooltip.idEnumerationRadius"));
        limitsPanel.add(idRadiusSpinner, lgbc);

        panel.add(limitsPanel, gbc);

        // --- File extension exclusions ---
        gbc.gridy++;
        JPanel extensionsPanel = new JPanel(new GridBagLayout());
        extensionsPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.options.excludeExtensions")));
        GridBagConstraints egbc = new GridBagConstraints();
        egbc.insets = new Insets(2, 5, 2, 5);
        egbc.fill = GridBagConstraints.BOTH;
        egbc.weightx = 1.0;
        egbc.weighty = 1.0;
        excludeExtensionsTextArea = new JTextArea(4, 30);
        excludeExtensionsTextArea.setToolTipText(
                Constant.messages.getString("crimsonautorize.options.excludeExtensions.tooltip"));
        extensionsPanel.add(new JScrollPane(excludeExtensionsTextArea), egbc);

        panel.add(extensionsPanel, gbc);

        // Push everything to the top
        gbc.gridy++;
        gbc.weighty = 1.0;
        gbc.fill = GridBagConstraints.BOTH;
        panel.add(new JPanel(), gbc);

        JScrollPane scrollPane = new JScrollPane(panel);
        scrollPane.setBorder(BorderFactory.createEmptyBorder());
        scrollPane.getVerticalScrollBar().setUnitIncrement(16);
        add(scrollPane, BorderLayout.CENTER);
    }

    @Override
    public void initParam(Object obj) {
        skipNoContentCheckbox.setSelected(options.isSkipNoContent());
        testUnauthenticatedCheckbox.setSelected(options.isTestUnauthenticated());
        testRequesterCheckbox.setSelected(options.isTestRequester());
        onlyInScopeCheckbox.setSelected(options.isOnlyInScope());
        safeMethodsOnlyCheckbox.setSelected(options.isSafeMethodsOnly());
        excludeLogoutPathsCheckbox.setSelected(options.isExcludeLogoutPaths());
        replaceDynamicTokensCheckbox.setSelected(options.isReplaceDynamicTokens());
        allowDestructiveCheckbox.setSelected(options.isAllowDestructiveOperations());
        useZapUsersCheckbox.setSelected(options.isUseZapUsers());
        probeSafeMethodsCheckbox.setSelected(options.isProbeSafeMethods());
        allowedHostsField.setText(options.getAllowedHosts());
        maxRequestsSpinner.setValue(options.getMaxRequestsPerRun());
        idRadiusSpinner.setValue(options.getIdEnumerationRadius());
        enableAlertsCheckbox.setSelected(options.isEnableAlerts());
        useAndLogicCheckbox.setSelected(options.isUseAndLogic());
        deduplicateRequestsCheckbox.setSelected(options.isDeduplicateRequests());
        deduplicationIncludeBodyCheckbox.setSelected(options.isDeduplicationIncludeBody());
        deduplicationWindowSpinner.setValue(options.getDeduplicationWindowSeconds());
        bodySimilarityThresholdSlider.setValue(options.getBodySimilarityThreshold());
        bodySimilarityThresholdValueLabel.setText(options.getBodySimilarityThreshold() + "%");
        bodyStripRegexesTextArea.setText(options.getBodyStripRegexes());
        authHeadersTextArea.setText(String.join("\n", options.getAuthHeadersToStrip()));
        authHeaderRegexTextArea.setText(String.join("\n", options.getAuthHeaderRegexToStrip()));
        excludeExtensionsTextArea.setText(String.join("\n", options.getExcludeExtensions()));
        maxMessageSizeField.setText(String.valueOf(options.getMaxMessageSizeMb()));
        maxResultsField.setText(String.valueOf(options.getMaxResults()));
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        try {
            String maxSizeText = maxMessageSizeField.getText().trim();
            if (!maxSizeText.isEmpty()) {
                int maxSizeMb = Integer.parseInt(maxSizeText);
                if (maxSizeMb < 1 || maxSizeMb > 100) {
                    throw new IllegalArgumentException(Constant.messages.getString(
                            "crimsonautorize.options.validation.maxMessageSize"));
                }
            }

            String maxResText = maxResultsField.getText().trim();
            if (!maxResText.isEmpty()) {
                int maxRes = Integer.parseInt(maxResText);
                if (maxRes < 100 || maxRes > 100000) {
                    throw new IllegalArgumentException(Constant.messages.getString(
                            "crimsonautorize.options.validation.maxResults"));
                }
            }

            validateRegexLines(bodyStripRegexesTextArea.getText(), "body strip regex");
            validateRegexLines(authHeaderRegexTextArea.getText(), "header strip regex");
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonautorize.options.validation.invalidNumber"), e);
        }
    }

    private static void validateRegexLines(String text, String label) {
        if (text == null) {
            return;
        }
        for (String line : text.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty()) {
                try {
                    Pattern.compile(trimmed);
                } catch (Exception e) {
                    throw new IllegalArgumentException(Constant.messages.getString(
                            "crimsonautorize.options.validation.invalidRegex", label, trimmed));
                }
            }
        }
    }

    /** Sets a callback invoked after options are saved successfully. */
    public void setOnOptionsSaved(Runnable callback) {
        this.onOptionsSaved = callback;
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        options.setSkipNoContent(skipNoContentCheckbox.isSelected());
        options.setTestUnauthenticated(testUnauthenticatedCheckbox.isSelected());
        options.setTestRequester(testRequesterCheckbox.isSelected());
        options.setOnlyInScope(onlyInScopeCheckbox.isSelected());
        options.setSafeMethodsOnly(safeMethodsOnlyCheckbox.isSelected());
        options.setExcludeLogoutPaths(excludeLogoutPathsCheckbox.isSelected());
        options.setReplaceDynamicTokens(replaceDynamicTokensCheckbox.isSelected());
        options.setAllowDestructiveOperations(allowDestructiveCheckbox.isSelected());
        options.setUseZapUsers(useZapUsersCheckbox.isSelected());
        options.setProbeSafeMethods(probeSafeMethodsCheckbox.isSelected());
        options.setAllowedHosts(allowedHostsField.getText());
        options.setMaxRequestsPerRun(((Number) maxRequestsSpinner.getValue()).intValue());
        options.setIdEnumerationRadius(((Number) idRadiusSpinner.getValue()).intValue());
        options.setEnableAlerts(enableAlertsCheckbox.isSelected());
        options.setUseAndLogic(useAndLogicCheckbox.isSelected());
        options.setDeduplicateRequests(deduplicateRequestsCheckbox.isSelected());
        options.setDeduplicationIncludeBody(deduplicationIncludeBodyCheckbox.isSelected());
        try {
            int seconds = (Integer) deduplicationWindowSpinner.getValue();
            if (seconds < 1 || seconds > 60) {
                throw new IllegalArgumentException(Constant.messages.getString(
                        "crimsonautorize.options.validation.dedupWindow"));
            }
            options.setDeduplicationWindowSeconds(seconds);
        } catch (ClassCastException e) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonautorize.options.validation.invalidNumber"), e);
        }

        options.setBodySimilarityThreshold(bodySimilarityThresholdSlider.getValue());
        options.setBodyStripRegexes(bodyStripRegexesTextArea.getText());
        options.setAuthHeadersToStrip(linesToList(authHeadersTextArea.getText()));
        options.setAuthHeaderRegexToStrip(linesToList(authHeaderRegexTextArea.getText()));
        options.setExcludeExtensions(linesToList(excludeExtensionsTextArea.getText()));

        try {
            int maxSizeMb = Integer.parseInt(maxMessageSizeField.getText().trim());
            if (maxSizeMb < 1 || maxSizeMb > 100) {
                throw new IllegalArgumentException(Constant.messages.getString(
                        "crimsonautorize.options.validation.maxMessageSize"));
            }
            options.setMaxMessageSizeMb(maxSizeMb);

            int maxRes = Integer.parseInt(maxResultsField.getText().trim());
            if (maxRes < 100 || maxRes > 100000) {
                throw new IllegalArgumentException(Constant.messages.getString(
                        "crimsonautorize.options.validation.maxResults"));
            }
            options.setMaxResults(maxRes);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonautorize.options.validation.invalidNumber"), e);
        }

        if (onOptionsSaved != null) {
            onOptionsSaved.run();
        }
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

    @Override
    public String getHelpIndex() {
        return null;
    }
}
