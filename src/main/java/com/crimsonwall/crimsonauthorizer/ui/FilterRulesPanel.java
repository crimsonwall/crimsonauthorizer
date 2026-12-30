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
import com.crimsonwall.crimsonauthorizer.InterceptionFilterRule;
import com.crimsonwall.crimsonauthorizer.InterceptionFilterRule.FilterType;

/** Reusable editor panel for interception filter rules. */
public final class FilterRulesPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private final DefaultTableModel tableModel;
    private final JTable table;
    private final JComboBox<FilterType> typeCombo = new JComboBox<>(FilterType.values());
    private final JTextField patternField = new JTextField(30);
    private final JCheckBox enabledCheckBox = new JCheckBox(
            Constant.messages.getString("crimsonautorize.label.enabled"), true);
    private final JButton addButton;
    private final JButton updateButton;
    private final JButton removeButton;
    private final List<InterceptionFilterRule> rules = new ArrayList<>();

    public FilterRulesPanel() {
        setLayout(new BorderLayout(5, 5));
        setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.filters.title")));

        JPanel inputPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 3, 3, 3);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        inputPanel.add(new JLabel(Constant.messages.getString("crimsonautorize.filters.type")), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1;
        inputPanel.add(typeCombo, gbc);

        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        inputPanel.add(new JLabel(Constant.messages.getString("crimsonautorize.filters.content")), gbc);
        gbc.gridx = 1;
        gbc.weightx = 1;
        inputPanel.add(patternField, gbc);

        gbc.gridx = 0;
        gbc.gridy = 2;
        gbc.gridwidth = 2;
        inputPanel.add(enabledCheckBox, gbc);

        JPanel buttonPanel = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 5, 0));
        addButton = new JButton(Constant.messages.getString("crimsonautorize.filters.add"));
        updateButton = new JButton(Constant.messages.getString("crimsonautorize.button.update"));
        removeButton = new JButton(Constant.messages.getString("crimsonautorize.filters.remove"));
        buttonPanel.add(addButton);
        buttonPanel.add(updateButton);
        buttonPanel.add(removeButton);
        gbc.gridy = 3;
        inputPanel.add(buttonPanel, gbc);

        add(inputPanel, BorderLayout.NORTH);

        tableModel = new DefaultTableModel(
                new Object[] {
                    Constant.messages.getString("crimsonautorize.users.column.enabled"),
                    Constant.messages.getString("crimsonautorize.filters.type"),
                    Constant.messages.getString("crimsonautorize.filters.content")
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
        add(new JScrollPane(table), BorderLayout.CENTER);

        typeCombo.setRenderer(localizedComboRenderer());
        addButton.addActionListener(e -> addRule());
        updateButton.addActionListener(e -> updateRule());
        removeButton.addActionListener(e -> removeRule());
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                loadSelectedRule();
            }
        });
        updateButtonStates();
    }

    private void updateButtonStates() {
        boolean selected = table.getSelectedRow() >= 0;
        updateButton.setEnabled(selected);
        removeButton.setEnabled(selected);
    }

    private InterceptionFilterRule readFields() {
        FilterType type = (FilterType) typeCombo.getSelectedItem();
        String pattern = patternField.getText();
        InterceptionFilterRule rule = new InterceptionFilterRule(type, pattern, enabledCheckBox.isSelected());
        if ((type == FilterType.URL_REGEX || type == FilterType.URL_NOT_REGEX)
                && rule.getCompiledRegex() == null) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.error.invalidPattern"),
                    Constant.messages.getString("crimsonautorize.filters.title"),
                    JOptionPane.ERROR_MESSAGE);
            return null;
        }
        return rule;
    }

    private void addRule() {
        InterceptionFilterRule rule = readFields();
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
        InterceptionFilterRule rule = readFields();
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
            InterceptionFilterRule rule = rules.get(idx);
            typeCombo.setSelectedItem(rule.getType());
            patternField.setText(rule.getPattern());
            enabledCheckBox.setSelected(rule.isEnabled());
        }
        updateButtonStates();
    }

    private void refreshTable() {
        tableModel.setRowCount(0);
        for (InterceptionFilterRule rule : rules) {
            tableModel.addRow(new Object[] {
                rule.isEnabled() ? "Yes" : "No",
                filterTypeLabel(rule.getType()),
                rule.getPattern()
            });
        }
    }

    public List<InterceptionFilterRule> getRules() {
        List<InterceptionFilterRule> copy = new ArrayList<>();
        for (InterceptionFilterRule rule : rules) {
            copy.add(rule.copy());
        }
        return copy;
    }

    public void setRules(List<InterceptionFilterRule> newRules) {
        rules.clear();
        if (newRules != null) {
            for (InterceptionFilterRule rule : newRules) {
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
    }

    private ListCellRenderer<? super FilterType> localizedComboRenderer() {
        return new DefaultListCellRenderer() {
            private static final long serialVersionUID = 1L;

            @Override
            public java.awt.Component getListCellRendererComponent(
                    JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                Object display = value instanceof FilterType ? filterTypeLabel((FilterType) value) : value;
                return super.getListCellRendererComponent(list, display, index, isSelected, cellHasFocus);
            }
        };
    }

    private static String filterTypeLabel(FilterType type) {
        if (type == null) {
            return "";
        }
        String key;
        switch (type) {
            case URL_CONTAINS: key = "filtertype.urlContains"; break;
            case URL_NOT_CONTAINS: key = "filtertype.urlNotContains"; break;
            case URL_REGEX: key = "filtertype.urlRegex"; break;
            case URL_NOT_REGEX: key = "filtertype.urlNotRegex"; break;
            case REQUEST_HEADERS_CONTAIN: key = "filtertype.requestHeadersContain"; break;
            case REQUEST_HEADERS_NOT_CONTAIN: key = "filtertype.requestHeadersNotContain"; break;
            case RESPONSE_BODY_CONTAINS: key = "filtertype.responseBodyContains"; break;
            case RESPONSE_BODY_NOT_CONTAINS: key = "filtertype.responseBodyNotContains"; break;
            case METHODS_ALLOWED: key = "filtertype.methodsAllowed"; break;
            case METHODS_IGNORED: key = "filtertype.methodsIgnored"; break;
            case SCOPE_ONLY: key = "filtertype.scopeOnly"; break;
            case IGNORE_OPTIONS: key = "filtertype.ignoreOptions"; break;
            default: return type.name();
        }
        return Constant.messages.getString("crimsonautorize." + key);
    }
}
