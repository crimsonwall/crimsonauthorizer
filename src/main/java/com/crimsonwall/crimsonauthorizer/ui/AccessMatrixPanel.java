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
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.table.DefaultTableModel;
import org.parosproxy.paros.Constant;
import com.crimsonwall.crimsonauthorizer.AccessMatrixRule;
import com.crimsonwall.crimsonauthorizer.AccessMatrixRule.Expectation;

/** Editor for expected-access matrix rules (role + method + endpoint pattern -> ALLOW/DENY). */
public final class AccessMatrixPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private final DefaultTableModel model = new DefaultTableModel(
            new Object[] {"Role", "Method", "Endpoint pattern", "Expected"}, 0) {
        private static final long serialVersionUID = 1L;
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JTable table = new JTable(model);
    private final JTextField roleField = new JTextField(12);
    private final JComboBox<String> methodCombo = new JComboBox<>(new String[] {"*", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"});
    private final JTextField endpointField = new JTextField(24);
    private final JComboBox<Expectation> expectedCombo = new JComboBox<>(Expectation.values());
    private final List<AccessMatrixRule> rules = new ArrayList<>();

    public AccessMatrixPanel() {
        setLayout(new BorderLayout(5, 5));
        setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
        JLabel hint = new JLabel(Constant.messages.getString("crimsonautorize.matrix.hint"));
        hint.setBorder(BorderFactory.createEmptyBorder(0, 4, 4, 4));
        add(hint, BorderLayout.NORTH);

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 3, 3, 3);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.gridx = 0; gbc.gridy = 0;
        form.add(new JLabel("Role:"), gbc);
        gbc.gridx = 1; form.add(roleField, gbc);
        gbc.gridx = 2; form.add(new JLabel("Method:"), gbc);
        gbc.gridx = 3; form.add(methodCombo, gbc);
        gbc.gridx = 4; form.add(new JLabel("Endpoint (wildcards *):"), gbc);
        gbc.gridx = 5; form.add(endpointField, gbc);
        gbc.gridx = 6; form.add(new JLabel("Expected:"), gbc);
        gbc.gridx = 7; form.add(expectedCombo, gbc);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        JButton addBtn = new JButton("Add");
        JButton updateBtn = new JButton(Constant.messages.getString("crimsonautorize.button.update"));
        JButton removeBtn = new JButton("Remove");
        buttons.add(addBtn); buttons.add(updateBtn); buttons.add(removeBtn);
        gbc.gridx = 0; gbc.gridy = 1; gbc.gridwidth = 8; form.add(buttons, gbc);
        add(form, BorderLayout.SOUTH);

        add(new JScrollPane(table), BorderLayout.CENTER);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int idx = table.getSelectedRow();
            if (idx >= 0 && idx < rules.size()) {
                AccessMatrixRule r = rules.get(idx);
                roleField.setText(r.getRole());
                methodCombo.setSelectedItem(r.getMethod());
                endpointField.setText(r.getEndpointPattern());
                expectedCombo.setSelectedItem(r.getExpectation());
            }
        });
        addBtn.addActionListener(e -> {
            AccessMatrixRule r = readRule();
            if (r != null) { rules.add(r); refresh(); }
        });
        updateBtn.addActionListener(e -> {
            int idx = table.getSelectedRow();
            if (idx < 0) return;
            AccessMatrixRule r = readRule();
            if (r != null) { rules.set(idx, r); refresh(); table.setRowSelectionInterval(idx, idx); }
        });
        removeBtn.addActionListener(e -> {
            int idx = table.getSelectedRow();
            if (idx >= 0) { rules.remove(idx); refresh(); }
        });
    }

    private AccessMatrixRule readRule() {
        String role = roleField.getText().trim();
        if (role.isEmpty()) role = "*";
        String endpoint = endpointField.getText().trim();
        if (endpoint.isEmpty()) endpoint = "*";
        if (!endpoint.startsWith("/")) endpoint = "/" + endpoint;
        return new AccessMatrixRule(role, (String) methodCombo.getSelectedItem(), endpoint,
                (Expectation) expectedCombo.getSelectedItem());
    }

    private void refresh() {
        model.setRowCount(0);
        for (AccessMatrixRule r : rules) {
            model.addRow(new Object[] {r.getRole(), r.getMethod(), r.getEndpointPattern(), r.getExpectation().name()});
        }
    }

    public List<AccessMatrixRule> getRules() {
        List<AccessMatrixRule> copy = new ArrayList<>();
        for (AccessMatrixRule r : rules) copy.add(r.copy());
        return copy;
    }

    public void setRules(List<AccessMatrixRule> newRules) {
        rules.clear();
        if (newRules != null) {
            for (AccessMatrixRule r : newRules) if (r != null) rules.add(r.copy());
        }
        refresh();
    }
}
