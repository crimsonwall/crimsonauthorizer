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
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SpinnerNumberModel;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableRowSorter;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import com.crimsonwall.crimsonauthorizer.ScopeUtils;
import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;

/**
 * Dialog allowing the tester to select which Site Tree requests to include in a full
 * application test and configure rate limiting/safety exclusions.
 */
public final class FullTestDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final RequestSelectionModel model;
    private final JTable table;
    private final JTextField searchField = new JTextField(20);
    private final JCheckBox inScopeOnlyCheckBox;
    private final JCheckBox safeMethodsOnlyCheckBox;
    private final JCheckBox skipLogoutCheckBox;
    private final JSpinner delaySpinner;
    private final JLabel countLabel = new JLabel();
    private final JCheckBox consentCheckBox = new JCheckBox(
            Constant.messages.getString("crimsonautorize.fulltest.dialog.consent"));
    private final boolean scopeDefined;
    private List<HttpMessage> selectedMessages = new ArrayList<>();
    private int delayMs;
    private boolean safeMethodsOnly;
    private boolean skipLogoutPaths;

    private static class RowData {
        final HttpMessage message;
        final String method;
        final String url;
        final boolean inScope;
        boolean selected;

        RowData(HttpMessage message, boolean inScope, boolean selected) {
            this.message = message;
            this.method = message.getRequestHeader().getMethod();
            String url;
            try {
                url = message.getRequestHeader().getURI().toString();
            } catch (Exception e) {
                url = "";
            }
            this.url = url;
            this.inScope = inScope;
            this.selected = selected;
        }
    }

    private static class RequestSelectionModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private final List<RowData> rows = new ArrayList<>();

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return 4;
        }

        @Override
        public String getColumnName(int column) {
            switch (column) {
                case 0:
                    return Constant.messages.getString("crimsonautorize.fulltest.dialog.select");
                case 1:
                    return Constant.messages.getString("crimsonautorize.table.method");
                case 2:
                    return Constant.messages.getString("crimsonautorize.table.url");
                case 3:
                    return Constant.messages.getString("crimsonautorize.fulltest.dialog.inScope");
                default:
                    return "";
            }
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return columnIndex == 0 ? Boolean.class : String.class;
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return columnIndex == 0;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            RowData row = rows.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return row.selected;
                case 1:
                    return row.method;
                case 2:
                    return row.url;
                case 3:
                    return row.inScope
                            ? Constant.messages.getString("crimsonautorize.fulltest.dialog.yes")
                            : Constant.messages.getString("crimsonautorize.fulltest.dialog.no");
                default:
                    return "";
            }
        }

        @Override
        public void setValueAt(Object aValue, int rowIndex, int columnIndex) {
            if (columnIndex == 0 && aValue instanceof Boolean) {
                rows.get(rowIndex).selected = (Boolean) aValue;
                fireTableRowsUpdated(rowIndex, rowIndex);
            }
        }

        void addRow(RowData row) {
            rows.add(row);
        }
    }

    public FullTestDialog(
            Component parent,
            List<HttpMessage> messages,
            boolean defaultInScopeOnly,
            CrimsonAutorizeOptions options) {
        super(JOptionPane.getFrameForComponent(parent),
                Constant.messages.getString("crimsonautorize.fulltest.dialog.title"),
                true);
        this.scopeDefined = ScopeUtils.hasScope();
        setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        setLayout(new BorderLayout(5, 5));

        model = new RequestSelectionModel();
        for (HttpMessage msg : messages) {
            if (msg == null || msg.getRequestHeader() == null) {
                continue;
            }
            String url;
            try {
                url = msg.getRequestHeader().getURI().toString();
            } catch (Exception e) {
                continue;
            }
            boolean inScope = !scopeDefined || ScopeUtils.isInScope(url);
            boolean selected = !defaultInScopeOnly || inScope;
            model.addRow(new RowData(msg, inScope, selected));
        }

        JPanel top = new JPanel(new GridBagLayout());
        top.setBorder(BorderFactory.createEmptyBorder(8, 8, 4, 8));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 3, 3, 3);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.gridx = 0;
        gbc.gridy = 0;
        top.add(new JLabel(Constant.messages.getString("crimsonautorize.fulltest.dialog.search")), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        top.add(searchField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        inScopeOnlyCheckBox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.scope.filter.inscope"),
                defaultInScopeOnly && scopeDefined);
        top.add(inScopeOnlyCheckBox, gbc);

        JPanel selectionButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        JButton selectAllButton = new JButton(
                Constant.messages.getString("crimsonautorize.fulltest.dialog.selectAll"));
        JButton clearButton = new JButton(
                Constant.messages.getString("crimsonautorize.fulltest.dialog.selectNone"));
        selectAllButton.addActionListener(e -> setVisibleSelection(true));
        clearButton.addActionListener(e -> setVisibleSelection(false));
        selectionButtons.add(selectAllButton);
        selectionButtons.add(clearButton);
        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.gridwidth = 3;
        top.add(selectionButtons, gbc);
        gbc.gridy = 2;
        top.add(consentCheckBox, gbc);

        add(top, BorderLayout.NORTH);

        table = new JTable(model);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(50);
        table.getColumnModel().getColumn(0).setMaxWidth(60);
        table.getColumnModel().getColumn(1).setPreferredWidth(70);
        table.getColumnModel().getColumn(2).setPreferredWidth(600);
        table.getColumnModel().getColumn(3).setPreferredWidth(70);
        TableRowSorter<RequestSelectionModel> sorter = new TableRowSorter<>(model);
        table.setRowSorter(sorter);

        Runnable updateFilter = () -> {
            String text = searchField.getText().trim().toLowerCase();
            boolean inScopeOnly = inScopeOnlyCheckBox.isSelected();
            sorter.setRowFilter(new RowFilter<RequestSelectionModel, Integer>() {
                @Override
                public boolean include(Entry<? extends RequestSelectionModel, ? extends Integer> entry) {
                    RowData row = model.rows.get(entry.getIdentifier());
                    if (inScopeOnly && !row.inScope) {
                        return false;
                    }
                    if (!text.isEmpty()) {
                        String haystack = (row.method + " " + row.url).toLowerCase();
                        return haystack.contains(text);
                    }
                    return true;
                }
            });
            updateCount();
        };
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                updateFilter.run();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                updateFilter.run();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                updateFilter.run();
            }
        });
        inScopeOnlyCheckBox.addActionListener(e -> updateFilter.run());
        model.addTableModelListener(e -> updateCount());

        add(new JScrollPane(table), BorderLayout.CENTER);

        JPanel optionsPanel = new JPanel(new GridBagLayout());
        optionsPanel.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.fulltest.dialog.options")));
        GridBagConstraints ogbc = new GridBagConstraints();
        ogbc.insets = new Insets(3, 4, 3, 4);
        ogbc.anchor = GridBagConstraints.WEST;
        ogbc.gridx = 0;
        ogbc.gridy = 0;
        ogbc.gridwidth = 2;

        safeMethodsOnlyCheckBox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.safeMethodsOnly"),
                options.isSafeMethodsOnly());
        skipLogoutCheckBox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.options.excludeLogoutPaths"),
                options.isExcludeLogoutPaths());
        optionsPanel.add(safeMethodsOnlyCheckBox, ogbc);
        ogbc.gridy++;
        optionsPanel.add(skipLogoutCheckBox, ogbc);

        ogbc.gridwidth = 1;
        ogbc.gridy++;
        optionsPanel.add(new JLabel(
                Constant.messages.getString("crimsonautorize.fulltest.dialog.delay")), ogbc);
        ogbc.gridx = 1;
        ogbc.fill = GridBagConstraints.HORIZONTAL;
        ogbc.weightx = 1;
        delaySpinner = new JSpinner(new SpinnerNumberModel(
                Math.max(0, Math.min(5000, options.getFullTestDelayMs())), 0, 5000, 100));
        optionsPanel.add(delaySpinner, ogbc);

        ogbc.gridx = 0;
        ogbc.gridy++;
        ogbc.gridwidth = 2;
        ogbc.weightx = 0;
        ogbc.fill = GridBagConstraints.NONE;
        JLabel note = new JLabel(Constant.messages.getString("crimsonautorize.fulltest.note"));
        note.setForeground(javax.swing.UIManager.getColor("Label.disabledForeground"));
        optionsPanel.add(note, ogbc);

        JPanel south = new JPanel(new BorderLayout(5, 5));
        south.setBorder(BorderFactory.createEmptyBorder(4, 8, 8, 8));
        south.add(optionsPanel, BorderLayout.CENTER);
        JPanel footer = new JPanel(new BorderLayout(5, 5));
        footer.add(countLabel, BorderLayout.WEST);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 0));
        JButton startButton = new JButton(
                Constant.messages.getString("crimsonautorize.fulltest.dialog.start"));
        JButton cancelButton = new JButton(
                Constant.messages.getString("crimsonautorize.dialog.cancel"));
        startButton.setEnabled(false);
        consentCheckBox.addActionListener(e -> startButton.setEnabled(consentCheckBox.isSelected()));
        startButton.addActionListener(e -> onStart());
        cancelButton.addActionListener(e -> dispose());
        buttons.add(startButton);
        buttons.add(cancelButton);
        footer.add(buttons, BorderLayout.EAST);
        south.add(footer, BorderLayout.SOUTH);
        add(south, BorderLayout.SOUTH);

        updateCount();
        setPreferredSize(new Dimension(900, 600));
        pack();
        setSize(Math.max(850, getWidth()), Math.max(560, getHeight()));
        setLocationRelativeTo(parent);
    }

    private void setVisibleSelection(boolean selected) {
        for (int viewRow = 0; viewRow < table.getRowCount(); viewRow++) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            model.rows.get(modelRow).selected = selected;
        }
        model.fireTableDataChanged();
        updateCount();
    }

    private void updateCount() {
        int selected = 0;
        for (RowData row : model.rows) {
            if (row.selected) {
                selected++;
            }
        }
        countLabel.setText(Constant.messages.getString(
                "crimsonautorize.fulltest.dialog.selected",
                String.valueOf(selected),
                String.valueOf(model.rows.size())));
    }

    private void onStart() {
        selectedMessages = new ArrayList<>();
        // Send only rows that the user can see. A filter hides the others.
        for (int i = 0; i < model.rows.size(); i++) {
            RowData row = model.rows.get(i);
            if (row.selected && table.convertRowIndexToView(i) >= 0) {
                selectedMessages.add(row.message);
            }
        }
        if (selectedMessages.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.fulltest.dialog.noneSelected"),
                    Constant.messages.getString("crimsonautorize.fulltest.dialog.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        delayMs = ((Number) delaySpinner.getValue()).intValue();
        safeMethodsOnly = safeMethodsOnlyCheckBox.isSelected();
        skipLogoutPaths = skipLogoutCheckBox.isSelected();
        dispose();
    }

    public List<HttpMessage> getSelectedMessages() {
        return selectedMessages;
    }

    public int getDelayMs() {
        return delayMs;
    }

    public boolean isSafeMethodsOnly() {
        return safeMethodsOnly;
    }

    public boolean isSkipLogoutPaths() {
        return skipLogoutPaths;
    }
}
