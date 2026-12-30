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
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.DefaultListCellRenderer;
import javax.swing.ListCellRenderer;
import javax.swing.JList;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableModel;
import org.parosproxy.paros.Constant;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule.RuleType;

/** Reusable editor panel for enforcement detector rules. */
public final class DetectorRulesPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private final DefaultTableModel tableModel;
    private final JTable table;
    private final JComboBox<RuleType> typeCombo = new JComboBox<>(RuleType.values());
    private final JTextField patternField = new JTextField(30);
    private final JCheckBox enabledCheckBox = new JCheckBox(
            Constant.messages.getString("crimsonautorize.label.enabled"), true);
    private final JCheckBox caseSensitiveCheckBox = new JCheckBox(
            Constant.messages.getString("crimsonautorize.detector.caseSensitive"), false);
    private final JButton addButton;
    private final JButton updateButton;
    private final JButton removeButton;
    private final List<EnforcementDetectorRule> rules = new ArrayList<>();

    public DetectorRulesPanel() {
        setLayout(new BorderLayout(5, 5));
        setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.detector.title")));

        JPanel inputPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 3, 3, 3);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        inputPanel.add(new JLabel(Constant.messages.getString("crimsonautorize.detector.type")), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1;
        inputPanel.add(typeCombo, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        inputPanel.add(new JLabel(Constant.messages.getString("crimsonautorize.detector.content")), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1;
        inputPanel.add(patternField, gbc);

        JPanel optionsPanel = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 5, 0));
        optionsPanel.add(enabledCheckBox);
        optionsPanel.add(caseSensitiveCheckBox);
        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.gridwidth = 2;
        inputPanel.add(optionsPanel, gbc);

        JPanel buttonPanel = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 5, 0));
        addButton = new JButton(Constant.messages.getString("crimsonautorize.detector.add"));
        updateButton = new JButton(Constant.messages.getString("crimsonautorize.button.update"));
        removeButton = new JButton(Constant.messages.getString("crimsonautorize.detector.remove"));
        buttonPanel.add(addButton);
        buttonPanel.add(updateButton);
        buttonPanel.add(removeButton);
        gbc.gridy = 3;
        inputPanel.add(buttonPanel, gbc);

        add(inputPanel, BorderLayout.NORTH);

        tableModel = new DefaultTableModel(
                new Object[] {
                    Constant.messages.getString("crimsonautorize.users.column.enabled"),
                    Constant.messages.getString("crimsonautorize.detector.type"),
                    Constant.messages.getString("crimsonautorize.detector.content"),
                    Constant.messages.getString("crimsonautorize.detector.caseSensitive")
                },
                0) {
            private static final long serialVersionUID = 1L;

            @Override
            public boolean isCellEditable(int row, int column) {
                return false;
            }
        };
        table = new JTable(tableModel);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getTableHeader().setReorderingAllowed(false);
        JScrollPane scrollPane = new JScrollPane(table);
        add(scrollPane, BorderLayout.CENTER);

        typeCombo.setRenderer(localizedComboRenderer());
        addButton.addActionListener(e -> addRule());
        updateButton.addActionListener(e -> updateRule());
        removeButton.addActionListener(e -> removeRule());
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                loadSelectedRule();
            }
        });
        updateButton.setEnabled(false);
        removeButton.setEnabled(false);
        updateButtonStates();
    }

    private void updateButtonStates() {
        boolean selected = table.getSelectedRow() >= 0;
        updateButton.setEnabled(selected);
        removeButton.setEnabled(selected);
    }

    private EnforcementDetectorRule readFields() {
        RuleType type = (RuleType) typeCombo.getSelectedItem();
        String pattern = patternField.getText();
        EnforcementDetectorRule rule = new EnforcementDetectorRule(
                type,
                pattern,
                enabledCheckBox.isSelected(),
                caseSensitiveCheckBox.isSelected());
        if (!rule.validateRegex()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.error.invalidPattern"),
                    Constant.messages.getString("crimsonautorize.detector.title"),
                    JOptionPane.ERROR_MESSAGE);
            return null;
        }
        return rule;
    }

    private void addRule() {
        EnforcementDetectorRule rule = readFields();
        if (rule == null) {
            return;
        }
        rules.add(rule);
        refreshTable();
        table.setRowSelectionInterval(rules.size() - 1, rules.size() - 1);
    }

    private void updateRule() {
        int idx = table.getSelectedRow();
        if (idx < 0) {
            return;
        }
        EnforcementDetectorRule rule = readFields();
        if (rule == null) {
            return;
        }
        rules.set(idx, rule);
        refreshTable();
        table.setRowSelectionInterval(idx, idx);
    }

    private void removeRule() {
        int idx = table.getSelectedRow();
        if (idx >= 0) {
            rules.remove(idx);
            refreshTable();
        }
    }

    private void loadSelectedRule() {
        int idx = table.getSelectedRow();
        if (idx >= 0 && idx < rules.size()) {
            EnforcementDetectorRule rule = rules.get(idx);
            typeCombo.setSelectedItem(rule.getType());
            patternField.setText(rule.getPattern());
            enabledCheckBox.setSelected(rule.isEnabled());
            caseSensitiveCheckBox.setSelected(rule.isRegexCaseSensitive());
        }
        updateButtonStates();
    }

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (EnforcementDetectorRule rule : rules) {
            tableModel.addRow(new Object[] {
                rule.isEnabled() ? "Yes" : "No",
                ruleTypeLabel(rule.getType()),
                rule.getPattern(),
                rule.isRegexCaseSensitive() ? "Yes" : "No"
            });
        }
    }

    public List<EnforcementDetectorRule> getRules() {
        List<EnforcementDetectorRule> copy = new ArrayList<>();
        for (EnforcementDetectorRule rule : rules) {
            copy.add(rule.copy());
        }
        return copy;
    }

    public void setRules(List<EnforcementDetectorRule> newRules) {
        rules.clear();
        if (newRules != null) {
            for (EnforcementDetectorRule rule : newRules) {
                if (rule != null) {
                    rules.add(rule.copy());
                }
            }
        }
        refreshTable();
        updateButtonStates();
    }

    public void clear() {
        rules.clear();
        refreshTable();
        patternField.setText("");
        enabledCheckBox.setSelected(true);
        caseSensitiveCheckBox.setSelected(false);
    }

    private ListCellRenderer<? super RuleType> localizedComboRenderer() {
        DefaultListCellRenderer renderer = new DefaultListCellRenderer() {
            private static final long serialVersionUID = 1L;

            @Override
            public java.awt.Component getListCellRendererComponent(
                    JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                Object display = value instanceof RuleType ? ruleTypeLabel((RuleType) value) : value;
                return super.getListCellRendererComponent(list, display, index, isSelected, cellHasFocus);
            }
        };
        return renderer;
    }

    private static String ruleTypeLabel(RuleType type) {
        if (type == null) {
            return "";
        }
        String key;
        switch (type) {
            case STATUS_CODE_EQUALS: key = "ruletype.statusCodeEquals"; break;
            case STATUS_CODE_NOT_EQUALS: key = "ruletype.statusCodeNotEquals"; break;
            case HEADERS_CONTAIN: key = "ruletype.headersContain"; break;
            case HEADERS_NOT_CONTAIN: key = "ruletype.headersNotContain"; break;
            case HEADERS_REGEX: key = "ruletype.headersRegex"; break;
            case HEADERS_NOT_REGEX: key = "ruletype.headersNotRegex"; break;
            case BODY_CONTAINS: key = "ruletype.bodyContains"; break;
            case BODY_NOT_CONTAINS: key = "ruletype.bodyNotContains"; break;
            case BODY_REGEX: key = "ruletype.bodyRegex"; break;
            case BODY_NOT_REGEX: key = "ruletype.bodyNotRegex"; break;
            case FULL_RESPONSE_CONTAINS: key = "ruletype.fullResponseContains"; break;
            case FULL_RESPONSE_NOT_CONTAINS: key = "ruletype.fullResponseNotContains"; break;
            case FULL_RESPONSE_REGEX: key = "ruletype.fullResponseRegex"; break;
            case FULL_RESPONSE_NOT_REGEX: key = "ruletype.fullResponseNotRegex"; break;
            case RESPONSE_LENGTH_EQUALS: key = "ruletype.responseLengthEquals"; break;
            case RESPONSE_LENGTH_NOT_EQUALS: key = "ruletype.responseLengthNotEquals"; break;
            default: return type.name();
        }
        return Constant.messages.getString("crimsonautorize." + key);
    }
}
