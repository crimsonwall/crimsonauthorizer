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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.DefaultTableModel;
import org.parosproxy.paros.Constant;
import com.crimsonwall.crimsonauthorizer.AccessMatrixEvaluator;
import com.crimsonwall.crimsonauthorizer.AccessMatrixRule;
import com.crimsonwall.crimsonauthorizer.AuthorizationResult;
import com.crimsonwall.crimsonauthorizer.EndpointUtils;
import com.crimsonwall.crimsonauthorizer.EnforcementStatus;
import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;

/** Coverage dashboard showing tested endpoints/roles, results, expected policy and reasons. */
public final class CoveragePanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private final transient ExtensionCrimsonAutorize extension;
    private final DefaultTableModel model = new DefaultTableModel(
            new Object[] {"Method", "Endpoint", "Role", "Result", "Confidence", "Expected", "Reasons"}, 0) {
        private static final long serialVersionUID = 1L;
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JTable table = new JTable(model);
    private final JLabel summary = new JLabel(" ");

    public CoveragePanel(ExtensionCrimsonAutorize extension) {
        this.extension = extension;
        setLayout(new BorderLayout(5, 5));
        JPanel top = new JPanel(new BorderLayout());
        summary.setBorder(javax.swing.BorderFactory.createEmptyBorder(6, 6, 4, 6));
        top.add(summary, BorderLayout.WEST);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 5));
        JButton refresh = new JButton("Refresh");
        refresh.addActionListener(e -> refresh());
        buttons.add(refresh);
        top.add(buttons, BorderLayout.EAST);
        add(top, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
        refresh();
    }

    public void refresh() {
        model.setRowCount(0);
        List<AccessMatrixRule> rules = extension.getOptions().getAccessMatrixRules();
        Map<String, Boolean> endpoints = new LinkedHashMap<>();
        int bypassed = 0;
        int policyViolations = 0;
        for (AuthorizationResult result : extension.getResults()) {
            String endpoint = EndpointUtils.normalizePath(result.getUrl());
            endpoints.put(result.getMethod() + " " + endpoint, true);
            if (result.getUnauthenticatedStatus() != null && result.getUnauthenticatedStatus() != EnforcementStatus.DISABLED) {
                AccessMatrixRule.Expectation exp =
                        AccessMatrixEvaluator.findExpectation(rules, "unauthenticated", result.getMethod(), endpoint);
                model.addRow(new Object[] {
                    result.getMethod(),
                    endpoint,
                    "unauth",
                    result.getUnauthenticatedStatus().getDisplayText(),
                    result.getUnauthenticatedConfidence().name(),
                    exp != null ? exp.name() : "",
                    result.getUnauthenticatedReasons()
                });
                if (result.getUnauthenticatedStatus() == EnforcementStatus.BYPASSED) bypassed++;
                if (result.getUnauthenticatedReasons().contains("POLICY_VIOLATION")) policyViolations++;
            }
            for (AuthorizationResult.UserTestResult ur : result.getUserResults().values()) {
                AccessMatrixRule.Expectation exp =
                        AccessMatrixEvaluator.findExpectation(rules, ur.getUserName(), result.getMethod(), endpoint);
                model.addRow(new Object[] {
                    result.getMethod(),
                    endpoint,
                    ur.getUserName(),
                    ur.getStatus().getDisplayText(),
                    ur.getConfidence().name(),
                    exp != null ? exp.name() : "",
                    ur.getReasonCodes()
                });
                if (ur.getStatus() == EnforcementStatus.BYPASSED) bypassed++;
                if (ur.getReasonCodes().contains("POLICY_VIOLATION")) policyViolations++;
            }
        }
        summary.setText("Endpoints: " + endpoints.size()
                + " | Rows: " + model.getRowCount()
                + " | Bypassed: " + bypassed
                + " | Policy violations: " + policyViolations
                + " | Matrix rules: " + rules.size());
    }
}
