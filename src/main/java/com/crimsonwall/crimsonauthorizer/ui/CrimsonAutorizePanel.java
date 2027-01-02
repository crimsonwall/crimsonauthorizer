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

import org.zaproxy.zap.utils.ZapHtmlLabel;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.KeyEvent;
import java.awt.event.InputEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.AbstractAction;
import javax.swing.KeyStroke;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.JToolBar;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.TableRowSorter;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.network.HttpMessage;
import com.crimsonwall.crimsonauthorizer.AuthCredentials;
import com.crimsonwall.crimsonauthorizer.AuthorizationResult;
import com.crimsonwall.crimsonauthorizer.AuthorizationResult.ReviewVerdict;
import com.crimsonwall.crimsonauthorizer.EnforcementStatus;
import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;
import com.crimsonwall.crimsonauthorizer.ResultsExportService;
import com.crimsonwall.crimsonauthorizer.ResultsPersistenceService;
import com.crimsonwall.crimsonauthorizer.ScopeUtils;
import com.crimsonwall.crimsonauthorizer.SessionValidator;

/** Main UI panel for Crimson Authorizer authorization test results. */
public final class CrimsonAutorizePanel extends AbstractPanel {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(CrimsonAutorizePanel.class);

    private final transient ExtensionCrimsonAutorize extension;
    private ResultsTableModel tableModel;
    private JTable resultsTable;
    private JToggleButton startStopButton;
    private JButton clearButton;
    private JButton exportButton;
    private JButton fullTestButton;
    private JLabel statusLabel;
    private JLabel warningLabel;

    // Filter components
    private JTextField filterSearchField;
    private JComboBox<String> filterStatusCombo;
    private JCheckBox inScopeOnlyCheckBox;
    private JCheckBox autoScrollCheckBox;
    private JCheckBox groupByEndpointCheckBox;
    private JLabel filterSummaryLabel;
    private JLabel emptyLabel;
    private JPanel resultsCards;
    private JPanel emptyButtonsPanel;
    private JLabel stateLabel;

    // Message viewer components
    private HttpMessageViewer originalViewer;
    private HttpMessageViewer unauthenticatedViewer;
    private final transient Map<String, HttpMessageViewer> userViewers = new java.util.LinkedHashMap<>();
    private JTabbedPane mainTabs;
    private DnDTabbedPane messageViewersTabs;
    private ConfigurationPanel configurationPanel;
    private SettingsPanel settingsPanel;
    private CoveragePanel coveragePanel;
    private JPopupMenu tablePopupMenu;

    // Store the current result for popup menu access
    private transient AuthorizationResult currentResult;

    // Auto-scroll state
    private boolean autoScrollEnabled = true;
    private boolean programmaticSelectionChange = false;
    private boolean testingConsentGiven = false;

    public CrimsonAutorizePanel(ExtensionCrimsonAutorize extension) {
        this.extension = extension;
        initialize();
        setIcon(ExtensionCrimsonAutorize.getIcon());
    }

    private void initialize() {
        setLayout(new BorderLayout());
        setName(Constant.messages.getString("crimsonautorize.panel.title"));

        mainTabs = new JTabbedPane();

        // Results tab
        JPanel resultsTab = new JPanel(new BorderLayout());

        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        mainSplit.setDividerLocation(300);
        mainSplit.setResizeWeight(0.4);
        mainSplit.setTopComponent(createResultsPanel());
        mainSplit.setBottomComponent(createMessageViewers());
        resultsTab.add(mainSplit, BorderLayout.CENTER);

        rebuildUserTabs();

        resultsTab.add(createStatusBar(), BorderLayout.SOUTH);

        mainTabs.addTab(Constant.messages.getString("crimsonautorize.tab.results"), resultsTab);

        configurationPanel = new ConfigurationPanel(extension.getOptions(), this::refreshTableColumns,
                extension::renameUser);
        mainTabs.addTab(Constant.messages.getString("crimsonautorize.tab.users"), configurationPanel);

        settingsPanel = new SettingsPanel(extension);
        mainTabs.addTab(Constant.messages.getString("crimsonautorize.tab.configuration"), settingsPanel);
        coveragePanel = new CoveragePanel(extension);
        mainTabs.addTab(Constant.messages.getString("crimsonautorize.tab.coverage"), coveragePanel);
        mainTabs.addChangeListener(e -> {
            if (mainTabs.getSelectedComponent() == settingsPanel) {
                settingsPanel.refreshInfo();
            } else if (mainTabs.getSelectedComponent() == coveragePanel) {
                coveragePanel.refresh();
            }
        });

        add(createToolbar(), BorderLayout.NORTH);
        add(mainTabs, BorderLayout.CENTER);
    }

    /** Shows the stored options. ZAP loads them after it builds this panel. */
    public void loadFromOptions() {
        settingsPanel.loadFromOptions();
        refreshTableColumns();
        coveragePanel.refresh();
    }

    /** Switches to the Users tab. */
    public void selectUsersTab() {
        mainTabs.setSelectedComponent(configurationPanel);
    }

    /** Switches to the Settings tab. */
    public void selectSettingsTab() {
        mainTabs.setSelectedComponent(settingsPanel);
    }

    private JPanel createToolbar() {
        JPanel toolbar = new JPanel(new BorderLayout());
        toolbar.setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 4));

        JToolBar actionsBar = new JToolBar();
        actionsBar.setFloatable(false);

        startStopButton = new JToggleButton(Constant.messages.getString("crimsonautorize.button.start"));
        startStopButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.startTesting"));
        startStopButton.setMnemonic(KeyEvent.VK_S);
        startStopButton.addActionListener(new StartStopListener());
        actionsBar.add(startStopButton);
        updateStartButtonState();

        actionsBar.addSeparator();

        clearButton = new JButton(Constant.messages.getString("crimsonautorize.button.clear"));
        clearButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.clearResults"));
        clearButton.setMnemonic(KeyEvent.VK_C);
        clearButton.setEnabled(false);
        clearButton.addActionListener(e -> clearResults());
        actionsBar.add(clearButton);

        exportButton = new JButton(Constant.messages.getString("crimsonautorize.button.export"));
        exportButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.exportResults"));
        exportButton.setMnemonic(KeyEvent.VK_E);
        exportButton.setEnabled(false);
        exportButton.addActionListener(new ExportListener());
        actionsBar.add(exportButton);

        JButton saveResultsButton = new JButton(
                Constant.messages.getString("crimsonautorize.button.saveResults"));
        saveResultsButton.setToolTipText(
                Constant.messages.getString("crimsonautorize.tooltip.saveResults"));
        saveResultsButton.addActionListener(e -> saveResultsToFile());
        actionsBar.add(saveResultsButton);

        JButton loadResultsButton = new JButton(
                Constant.messages.getString("crimsonautorize.button.loadResults"));
        loadResultsButton.setToolTipText(
                Constant.messages.getString("crimsonautorize.tooltip.loadResults"));
        loadResultsButton.addActionListener(e -> loadResultsFromFile());
        actionsBar.add(loadResultsButton);

        fullTestButton = new JButton(Constant.messages.getString("crimsonautorize.fulltest.button"));
        fullTestButton.setToolTipText(Constant.messages.getString("crimsonautorize.fulltest.tooltip.open"));
        fullTestButton.addActionListener(e -> {
            mainTabs.setSelectedComponent(settingsPanel);
            settingsPanel.refreshInfo();
        });
        actionsBar.add(fullTestButton);

        toolbar.add(actionsBar, BorderLayout.CENTER);
        return toolbar;
    }

    private JPanel createResultsPanel() {
        JPanel panel = new JPanel(new BorderLayout());

        panel.add(createFilterPanel(), BorderLayout.NORTH);

        tableModel = new ResultsTableModel();
        resultsTable = new JTable(tableModel);
        resultsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        resultsTable.setAutoCreateRowSorter(true);
        resultsTable.setDefaultRenderer(Object.class, new ResultsTableCellRenderer(tableModel));
        resultsTable.setDefaultRenderer(Integer.class, new ResultsTableCellRenderer(tableModel));
        resultsTable.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                handleSelectionChange();
                            }
                        });

        addTablePopupMenu();
        configureColumnWidths();
        resultsTable.setToolTipText(Constant.messages.getString("crimsonautorize.results.table.tooltip"));
        resultsTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && resultsTable.rowAtPoint(e.getPoint()) >= 0) {
                    int row = resultsTable.rowAtPoint(e.getPoint());
                    int modelRow = resultsTable.convertRowIndexToModel(row);
                    AuthorizationResult result = tableModel.getResultAt(modelRow);
                    if (result == null) {
                        return;
                    }
                    int viewCol = resultsTable.columnAtPoint(e.getPoint());
                    int modelCol = viewCol >= 0 ? resultsTable.convertColumnIndexToModel(viewCol) : -1;
                    if (modelCol == 7 || modelCol == 8) {
                        editReview(result);
                        return;
                    }
                    String userName = modelCol >= 0 ? tableModel.getUserNameForColumn(modelCol) : null;
                    HttpMessage msg = result.getOriginalMessage();
                    if (userName != null) {
                        AuthorizationResult.UserTestResult ur = result.getUserResults().get(userName);
                        if (ur != null && ur.getModifiedMessage() != null) {
                            msg = ur.getModifiedMessage();
                        }
                    }
                    sendToRequestTab(msg);
                }
            }
        });

        CardLayout cardLayout = new CardLayout();
        resultsCards = new JPanel(cardLayout);
        JPanel emptyPanel = new JPanel(new GridBagLayout());
        GridBagConstraints egbc = new GridBagConstraints();
        egbc.gridx = 0;
        egbc.gridy = 0;
        egbc.insets = new Insets(10, 10, 10, 10);
        egbc.anchor = GridBagConstraints.CENTER;
        // The text is fixed. ZAP shows HTML only in this label type.
        emptyLabel = new ZapHtmlLabel("");
        emptyLabel.setHorizontalAlignment(javax.swing.SwingConstants.CENTER);
        emptyLabel.setVerticalAlignment(javax.swing.SwingConstants.CENTER);
        emptyLabel.setBorder(BorderFactory.createEmptyBorder(20, 30, 10, 30));
        emptyLabel.setForeground(UIManager.getColor("Label.disabledForeground"));
        emptyLabel.setFont(emptyLabel.getFont().deriveFont(Font.PLAIN, 13f));
        emptyPanel.add(emptyLabel, egbc);

        JPanel emptyButtons = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.CENTER, 8, 0));
        JButton emptyAddUser = new JButton(
                Constant.messages.getString("crimsonautorize.results.empty.addUser"));
        emptyAddUser.addActionListener(e -> {
            selectUsersTab();
            configurationPanel.getUserPanel().addUser();
        });
        JButton emptySettings = new JButton(
                Constant.messages.getString("crimsonautorize.results.empty.openSettings"));
        emptySettings.addActionListener(e -> selectSettingsTab());
        emptyButtonsPanel = emptyButtons;
        emptyButtons.add(emptyAddUser);
        emptyButtons.add(emptySettings);
        egbc.gridy = 1;
        emptyPanel.add(emptyButtons, egbc);
        resultsCards.add(emptyPanel, "empty");
        resultsCards.add(new JScrollPane(resultsTable), "table");
        panel.add(resultsCards, BorderLayout.CENTER);
        updateEmptyState();

        // Ctrl+F focuses the filter search field
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(
                KeyStroke.getKeyStroke(KeyEvent.VK_F, InputEvent.CTRL_DOWN_MASK), "focusFilter");
        getActionMap().put("focusFilter", new AbstractAction() {
            private static final long serialVersionUID = 1L;

            @Override
            public void actionPerformed(ActionEvent e) {
                mainTabs.setSelectedIndex(0);
                filterSearchField.requestFocusInWindow();
                filterSearchField.selectAll();
            }
        });

        return panel;
    }

    private void updateEmptyState() {
        if (resultsCards == null || emptyLabel == null) {
            return;
        }
        CardLayout layout = (CardLayout) resultsCards.getLayout();
        if (tableModel.getRowCount() == 0) {
            emptyLabel.setText("<html><div style='text-align:center;'>"
                    + "<b>" + Constant.messages.getString("crimsonautorize.results.empty.title") + "</b><br><br>"
                    + Constant.messages.getString("crimsonautorize.results.empty.message")
                    + "</div></html>");
            if (emptyButtonsPanel != null) {
                emptyButtonsPanel.setVisible(true);
            }
            layout.show(resultsCards, "empty");
        } else if (resultsTable.getRowCount() == 0) {
            emptyLabel.setText(Constant.messages.getString("crimsonautorize.results.nomatch"));
            if (emptyButtonsPanel != null) {
                emptyButtonsPanel.setVisible(false);
            }
            layout.show(resultsCards, "empty");
        } else {
            layout.show(resultsCards, "table");
        }
    }

    private void configureColumnWidths() {
        if (resultsTable == null || resultsTable.getColumnCount() < 6) {
            return;
        }
        resultsTable.getColumnModel().getColumn(0).setPreferredWidth(35);
        resultsTable.getColumnModel().getColumn(1).setPreferredWidth(60);
        resultsTable.getColumnModel().getColumn(2).setPreferredWidth(60);
        resultsTable.getColumnModel().getColumn(3).setPreferredWidth(320);
        resultsTable.getColumnModel().getColumn(4).setPreferredWidth(70);
        resultsTable.getColumnModel().getColumn(5).setPreferredWidth(70);
        resultsTable.getColumnModel().getColumn(6).setPreferredWidth(50);
        resultsTable.getColumnModel().getColumn(7).setPreferredWidth(100);
        resultsTable.getColumnModel().getColumn(8).setPreferredWidth(140);
    }

    private JPanel createFilterPanel() {
        JPanel filterPanel = new JPanel(new BorderLayout());
        filterPanel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));

        JPanel filters = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(0, 0, 0, 5);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        filters.add(new JLabel(Constant.messages.getString("crimsonautorize.filter.status")), gbc);

        gbc.gridx = 1;
        gbc.weightx = 0;
        List<String> statusOptions = new ArrayList<>();
        statusOptions.add(Constant.messages.getString("crimsonautorize.filter.all"));
        for (EnforcementStatus status : EnforcementStatus.values()) {
            statusOptions.add(status.getDisplayText());
        }
        filterStatusCombo = new JComboBox<>(statusOptions.toArray(new String[0]));
        filterStatusCombo.setSelectedIndex(0);
        filterStatusCombo.setToolTipText(
                Constant.messages.getString("crimsonautorize.filter.status.tooltip"));
        filterStatusCombo.addActionListener(e -> applyFilter());
        filters.add(filterStatusCombo, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        inScopeOnlyCheckBox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.scope.filter.inscope"));
        inScopeOnlyCheckBox.setToolTipText(
                Constant.messages.getString("crimsonautorize.scope.filter.tooltip"));
        inScopeOnlyCheckBox.addActionListener(e -> applyFilter());
        filters.add(inScopeOnlyCheckBox, gbc);

        gbc.gridx = 3;
        gbc.weightx = 0;
        filters.add(new JLabel(Constant.messages.getString("crimsonautorize.filter.search")), gbc);

        gbc.gridx = 4;
        gbc.weightx = 1;
        filterSearchField = new JTextField();
        filterSearchField.putClientProperty(
                "JTextField.placeholderText",
                Constant.messages.getString("crimsonautorize.filter.search.placeholder"));
        filterSearchField.setToolTipText(
                Constant.messages.getString("crimsonautorize.filter.search.tooltip"));
        filterSearchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                applyFilter();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                applyFilter();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                applyFilter();
            }
        });
        filters.add(filterSearchField, gbc);

        gbc.gridx = 5;
        gbc.weightx = 0;
        autoScrollCheckBox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.filter.follow"), true);
        autoScrollCheckBox.setToolTipText(
                Constant.messages.getString("crimsonautorize.filter.follow.tooltip"));
        autoScrollCheckBox.addActionListener(e -> autoScrollEnabled = autoScrollCheckBox.isSelected());
        filters.add(autoScrollCheckBox, gbc);

        gbc.gridx = 6;
        gbc.weightx = 0;
        groupByEndpointCheckBox = new JCheckBox(
                Constant.messages.getString("crimsonautorize.filter.groupByEndpoint"), false);
        groupByEndpointCheckBox.setToolTipText(
                Constant.messages.getString("crimsonautorize.filter.groupByEndpoint.tooltip"));
        groupByEndpointCheckBox.addActionListener(e -> {
            tableModel.setGroupByEndpoint(groupByEndpointCheckBox.isSelected());
            applyFilter();
            updateFilterSummary();
            updateEmptyState();
        });
        filters.add(groupByEndpointCheckBox, gbc);

        gbc.gridx = 7;
        gbc.weightx = 0;
        JButton clearFiltersButton = new JButton(
                Constant.messages.getString("crimsonautorize.filter.clear"));
        clearFiltersButton.addActionListener(e -> {
            filterStatusCombo.setSelectedIndex(0);
            filterSearchField.setText("");
            inScopeOnlyCheckBox.setSelected(false);
            if (groupByEndpointCheckBox != null) {
                groupByEndpointCheckBox.setSelected(false);
                tableModel.setGroupByEndpoint(false);
            }
            applyFilter();
        });
        filters.add(clearFiltersButton, gbc);

        filterPanel.add(filters, BorderLayout.CENTER);
        filterSummaryLabel = new JLabel(" ");
        filterSummaryLabel.setBorder(BorderFactory.createEmptyBorder(3, 5, 0, 5));
        filterPanel.add(filterSummaryLabel, BorderLayout.SOUTH);
        return filterPanel;
    }

    private void applyFilter() {
        String searchText = filterSearchField.getText().trim().toLowerCase();
        String selectedStatus = (String) filterStatusCombo.getSelectedItem();
        if (selectedStatus == null) {
            selectedStatus = Constant.messages.getString("crimsonautorize.filter.all");
        }
        final String finalStatus = selectedStatus;
        final boolean inScopeOnly = inScopeOnlyCheckBox.isSelected();

        RowFilter<ResultsTableModel, Integer> rowFilter = new RowFilter<ResultsTableModel, Integer>() {
            @Override
            public boolean include(RowFilter.Entry<? extends ResultsTableModel, ? extends Integer> entry) {
                if (entry == null) {
                    return true;
                }
                ResultsTableModel model = entry.getModel();
                int modelRow = entry.getIdentifier();
                AuthorizationResult result = model.getResultAt(modelRow);
                if (result == null) {
                    return true;
                }

                EnforcementStatus worstStatus = result.getWorstStatus();
                if (!finalStatus.equals(Constant.messages.getString("crimsonautorize.filter.all"))
                        && !worstStatus.getDisplayText().equals(finalStatus)) {
                    return false;
                }

                if (inScopeOnly && !ScopeUtils.isInScope(result.getUrl())) {
                    return false;
                }

                if (!searchText.isEmpty()) {
                    StringBuilder haystack = new StringBuilder();
                    haystack.append(result.getMethod()).append(' ')
                            .append(result.getUrl()).append(' ')
                            .append(worstStatus.getDisplayText());
                    if (result.getUnauthenticatedStatus() != null) {
                        haystack.append(' ').append(result.getUnauthenticatedStatus().getDisplayText());
                    }
                    for (AuthorizationResult.UserTestResult ur : result.getUserResults().values()) {
                        haystack.append(' ').append(ur.getStatus().getDisplayText());
                    }
                    if (!haystack.toString().toLowerCase().contains(searchText)) {
                        return false;
                    }
                }
                return true;
            }
        };

        try {
            @SuppressWarnings("unchecked")
            TableRowSorter<ResultsTableModel> sorter =
                    (TableRowSorter<ResultsTableModel>) resultsTable.getRowSorter();
            if (sorter != null) {
                sorter.setRowFilter(rowFilter);
            }
        } catch (Exception e) {
            LOGGER.error("Error applying filter", e);
        }
        updateFilterSummary();
        updateEmptyState();
    }

    private void updateFilterSummary() {
        if (filterSummaryLabel != null && tableModel != null && resultsTable != null) {
            filterSummaryLabel.setText(Constant.messages.getString(
                    "crimsonautorize.filter.showing",
                    String.valueOf(resultsTable.getRowCount()),
                    String.valueOf(tableModel.getRowCount())));
        }
    }

    private void addTablePopupMenu() {
        tablePopupMenu = new JPopupMenu();

        resultsTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                showPopupIfNeeded(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                showPopupIfNeeded(e);
            }

            private void showPopupIfNeeded(MouseEvent e) {
                if (e.isPopupTrigger()) {
                    showTablePopupMenu(e);
                }
            }
        });
    }

    private JPanel createMessageViewers() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));

        messageViewersTabs = new DnDTabbedPane();
        messageViewersTabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);

        JPanel originalPanel = new JPanel(new BorderLayout());
        originalViewer = new HttpMessageViewer();
        originalPanel.add(originalViewer, BorderLayout.CENTER);

        originalViewer.addPopupMenu(
                Constant.messages.getString("crimsonautorize.menu.sendOriginal"),
                () -> currentResult != null ? currentResult.getOriginalMessage() : null,
                Constant.messages.getString("crimsonautorize.menu.copyUrl"),
                () -> getUrlFromMessage(currentResult != null ? currentResult.getOriginalMessage() : null));

        messageViewersTabs.addTab(
                Constant.messages.getString("crimsonautorize.label.original"),
                originalPanel);

        panel.add(messageViewersTabs, BorderLayout.CENTER);
        return panel;
    }

    private JPanel createStatusBar() {
        JPanel panel = new JPanel(new BorderLayout());
        statusLabel = new JLabel();
        statusLabel.setBorder(BorderFactory.createEmptyBorder(2, 5, 2, 5));
        panel.add(statusLabel, BorderLayout.WEST);
        warningLabel = new JLabel();
        warningLabel.setBorder(BorderFactory.createEmptyBorder(2, 8, 2, 8));
        panel.add(warningLabel, BorderLayout.SOUTH);
        stateLabel = new JLabel();
        stateLabel.setBorder(BorderFactory.createEmptyBorder(2, 8, 2, 8));
        stateLabel.setFont(stateLabel.getFont().deriveFont(Font.BOLD));
        panel.add(stateLabel, BorderLayout.EAST);
        updateStatus();
        updateFilterSummary();
        return panel;
    }

    /** Add a new result to the table. Called from the EDT. */
    public void addResult(AuthorizationResult result) {
        // The grouped view reloads all rows, so remember the row that the user reads.
        int selectedRow = resultsTable.getSelectedRow();
        AuthorizationResult selected =
                selectedRow < 0
                        ? null
                        : tableModel.getResultAt(resultsTable.convertRowIndexToModel(selectedRow));
        tableModel.addResult(result);
        repaintUsers();
        if (!autoScrollEnabled && selected != null && resultsTable.getSelectedRow() < 0) {
            for (int row = 0; row < tableModel.getRowCount(); row++) {
                if (tableModel.getResultAt(row).getId() == selected.getId()) {
                    int viewRow = resultsTable.convertRowIndexToView(row);
                    if (viewRow >= 0) {
                        programmaticSelectionChange = true;
                        resultsTable.setRowSelectionInterval(viewRow, viewRow);
                        programmaticSelectionChange = false;
                        handleSelectionChange();
                    }
                    break;
                }
            }
        }
        updateStatus();
        clearButton.setEnabled(true);
        exportButton.setEnabled(true);
        updateFilterSummary();
        updateEmptyState();

        if (autoScrollEnabled) {
            int lastModelRow = tableModel.getRowCount() - 1;
            TableRowSorter<?> sorter = (TableRowSorter<?>) resultsTable.getRowSorter();
            int lastViewRow = sorter != null ? sorter.convertRowIndexToView(lastModelRow) : lastModelRow;
            if (lastViewRow >= 0) {
                programmaticSelectionChange = true;
                resultsTable.setRowSelectionInterval(lastViewRow, lastViewRow);
                resultsTable.scrollRectToVisible(resultsTable.getCellRect(lastViewRow, 0, true));
                programmaticSelectionChange = false;
            }
        }
    }

    /** Updates an existing result in the table. Called from the EDT after re-testing. */
    public void updateResult(AuthorizationResult result) {
        tableModel.updateResult(result);
        repaintUsers();
        updateStatus();
        updateFilterSummary();
        updateEmptyState();
        if (coveragePanel != null) coveragePanel.refresh();

        int selectedRow = resultsTable.getSelectedRow();
        if (selectedRow >= 0) {
            int modelRow = resultsTable.convertRowIndexToModel(selectedRow);
            AuthorizationResult selected = tableModel.getResultAt(modelRow);
            if (selected != null && selected.getId() == result.getId()) {
                currentResult = result;
                updateMessageViewers();
            }
        }
    }

    private void handleSelectionChange() {
        if (programmaticSelectionChange) {
            updateMessageViewers();
            return;
        }

        int selectedRow = resultsTable.getSelectedRow();
        int rowCount = resultsTable.getRowCount();
        if (selectedRow >= 0 && rowCount > 0) {
            autoScrollEnabled = (selectedRow == rowCount - 1);
            if (autoScrollCheckBox != null && autoScrollCheckBox.isSelected() != autoScrollEnabled) {
                autoScrollCheckBox.setSelected(autoScrollEnabled);
            }
        }
        updateMessageViewers();
    }

    /** Called by the Clear button — shows confirmation dialog, then clears if confirmed. */
    public void clearResults() {
        int confirm = JOptionPane.showConfirmDialog(
                this,
                Constant.messages.getString("crimsonautorize.confirm.clear"),
                Constant.messages.getString("crimsonautorize.confirm.clear.title"),
                JOptionPane.YES_NO_OPTION);
        if (confirm == JOptionPane.YES_OPTION) {
            extension.clearResults();
        }
    }

    /** Clears the table and viewers without showing a dialog. Called by extension.clearResults(). */
    public void clearTable() {
        tableModel.clearResults();
        originalViewer.clear();
        autoScrollEnabled = true;
        if (unauthenticatedViewer != null) {
            unauthenticatedViewer.clear();
        }
        for (HttpMessageViewer viewer : userViewers.values()) {
            viewer.clear();
        }
        currentResult = null;
        clearButton.setEnabled(false);
        exportButton.setEnabled(false);
        autoScrollEnabled = true;
        if (autoScrollCheckBox != null) {
            autoScrollCheckBox.setSelected(true);
        }
        updateStatus();
        updateFilterSummary();
        updateEmptyState();
        if (coveragePanel != null) coveragePanel.refresh();
    }

    /** Refresh table columns when users/options change. */
    public void refreshTableColumns() {
        SessionValidator.clearCache();
        int selectedModelId = -1;
        int selectedViewRow = resultsTable.getSelectedRow();
        if (selectedViewRow >= 0) {
            AuthorizationResult selected =
                    tableModel.getResultAt(resultsTable.convertRowIndexToModel(selectedViewRow));
            if (selected != null) {
                selectedModelId = selected.getId();
            }
        }

        tableModel.setUsers(extension.getUsers());
        tableModel.setTestUnauthenticated(extension.getOptions().isTestUnauthenticated());
        tableModel.setMaxResults(extension.getOptions().getMaxResults());
        configureColumnWidths();
        rebuildUserTabs();
        updateStartButtonState();
        updateStatus();
        applyFilter();
        updateEmptyState();

        if (selectedModelId >= 0) {
            for (int i = 0; i < tableModel.getRowCount(); i++) {
                AuthorizationResult r = tableModel.getResultAt(i);
                if (r != null && r.getId() == selectedModelId) {
                    int viewRow = resultsTable.convertRowIndexToView(i);
                    if (viewRow >= 0) {
                        programmaticSelectionChange = true;
                        resultsTable.setRowSelectionInterval(viewRow, viewRow);
                        programmaticSelectionChange = false;
                    }
                    currentResult = r;
                    break;
                }
            }
        }
        updateMessageViewers();
    }

    /** Refreshes the Users tab table after API changes. */
    public void refreshUsersTab() {
        if (configurationPanel != null) {
            configurationPanel.getUserPanel().setUsers(extension.getUsers());
        }
    }

    /** Updates the Start/Stop button state when testing is started/stopped programmatically. */
    public void setTestingActive(boolean active) {
        if (startStopButton == null) {
            return;
        }
        startStopButton.setSelected(active);
        startStopButton.setText(Constant.messages.getString(
                active ? "crimsonautorize.button.stop" : "crimsonautorize.button.start"));
        startStopButton.setToolTipText(Constant.messages.getString(
                active ? "crimsonautorize.tooltip.stopTesting" : "crimsonautorize.tooltip.startTesting"));
        if (!active) {
            updateStartButtonState();
        }
        updateStatus();
    }

    /** Enables or disables the Start button based on whether there is something to test. */
    private void updateStartButtonState() {
        if (startStopButton.isSelected()) {
            return;
        }
        boolean hasUsers = !extension.getUsers().isEmpty();
        boolean testUnauth = extension.getOptions().isTestUnauthenticated();
        boolean canStart = hasUsers || testUnauth;
        startStopButton.setEnabled(canStart);
        if (startStopButton != null) {
            startStopButton.setToolTipText(Constant.messages.getString(canStart
                    ? "crimsonautorize.tooltip.startTesting"
                    : "crimsonautorize.tooltip.startDisabled"));
        }
    }

    /** Rebuilds the user tabs when the user list changes, preserving user tab order. */
    private void rebuildUserTabs() {
        if (messageViewersTabs == null) {
            return;
        }

        int selectedIndex = messageViewersTabs.getSelectedIndex();
        List<String> previousOrder = new ArrayList<>();
        int fixedTabs = extension.getOptions().isTestUnauthenticated() ? 2 : 1;
        for (int i = fixedTabs; i < messageViewersTabs.getTabCount(); i++) {
            previousOrder.add(messageViewersTabs.getTitleAt(i));
        }

        while (messageViewersTabs.getTabCount() > 1) {
            messageViewersTabs.remove(1);
        }
        userViewers.clear();
        unauthenticatedViewer = null;

        if (extension.getOptions().isTestUnauthenticated()) {
            JPanel unauthenticatedPanel = new JPanel(new BorderLayout());
            unauthenticatedViewer = new HttpMessageViewer();
            unauthenticatedPanel.add(unauthenticatedViewer, BorderLayout.CENTER);
            unauthenticatedViewer.addPopupMenu(
                    Constant.messages.getString("crimsonautorize.menu.sendUnauth"),
                    () -> currentResult != null ? currentResult.getUnauthenticatedMessage() : null,
                    Constant.messages.getString("crimsonautorize.menu.copyUrl"),
                    () -> getUrlFromMessage(currentResult != null
                            ? currentResult.getUnauthenticatedMessage()
                            : null));
            messageViewersTabs.addTab(
                    Constant.messages.getString("crimsonautorize.label.unauthenticated"),
                    unauthenticatedPanel);
        }

        List<AuthCredentials> users = extension.getUsers();
        List<AuthCredentials> orderedUsers = new ArrayList<>();
        if (previousOrder != null) {
            for (String name : previousOrder) {
                for (AuthCredentials user : users) {
                    if (user.getUserName().equals(name) && !orderedUsers.contains(user)) {
                        orderedUsers.add(user);
                    }
                }
            }
        }
        for (AuthCredentials user : users) {
            if (!orderedUsers.contains(user)) {
                orderedUsers.add(user);
            }
        }

        for (AuthCredentials user : orderedUsers) {
            String userName = user.getUserName();
            if (userName == null || userName.trim().isEmpty()) {
                continue;
            }
            JPanel userPanel = new JPanel(new BorderLayout());
            HttpMessageViewer viewer = new HttpMessageViewer();
            userPanel.add(viewer, BorderLayout.CENTER);

            final String finalUserName = userName;
            viewer.addPopupMenu(
                    Constant.messages.getString("crimsonautorize.menu.sendModified", userName),
                    () -> getUserMessage(finalUserName),
                    Constant.messages.getString("crimsonautorize.menu.copyUrl"),
                    () -> getUrlFromMessage(getUserMessage(finalUserName)));

            userViewers.put(userName, viewer);
            messageViewersTabs.addTab(userName, userPanel);
        }

        if (selectedIndex >= 0 && selectedIndex < messageViewersTabs.getTabCount()) {
            messageViewersTabs.setSelectedIndex(selectedIndex);
        } else {
            messageViewersTabs.setSelectedIndex(0);
        }
        updateMessageViewers();
    }

    private HttpMessage getUserMessage(String userName) {
        if (currentResult == null) {
            return null;
        }
        AuthorizationResult.UserTestResult userResult = currentResult.getUserResults().get(userName);
        return userResult != null ? userResult.getModifiedMessage() : null;
    }

    public ConfigurationPanel getConfigurationPanel() {
        return configurationPanel;
    }

    private void updateMessageViewers() {
        int selectedRow = resultsTable.getSelectedRow();
        if (selectedRow >= 0) {
            int modelRow = resultsTable.convertRowIndexToModel(selectedRow);
            currentResult = tableModel.getResultAt(modelRow);
        } else {
            currentResult = null;
        }
        if (currentResult == null) {
            originalViewer.clear();
            if (unauthenticatedViewer != null) {
                unauthenticatedViewer.clear();
            }
            for (HttpMessageViewer viewer : userViewers.values()) {
                viewer.clear();
            }
            return;
        }

        originalViewer.setMessage(currentResult.getOriginalMessage(), null);

        if (unauthenticatedViewer != null) {
            HttpMessage unauthMsg = currentResult.getUnauthenticatedMessage();
            if (unauthMsg != null) {
                unauthenticatedViewer.setMessage(unauthMsg, currentResult.getOriginalMessage());
            } else {
                unauthenticatedViewer.clear();
            }
        }

        for (Map.Entry<String, HttpMessageViewer> entry : userViewers.entrySet()) {
            String userName = entry.getKey();
            HttpMessageViewer viewer = entry.getValue();
            AuthorizationResult.UserTestResult userResult =
                    currentResult.getUserResults().get(userName);
            if (userResult != null && userResult.getModifiedMessage() != null) {
                viewer.setMessage(userResult.getModifiedMessage(), currentResult.getOriginalMessage());
            } else {
                viewer.clear();
            }
        }
    }

    private String getUrlFromMessage(HttpMessage msg) {
        if (msg == null || msg.getRequestHeader() == null) {
            return null;
        }
        try {
            return msg.getRequestHeader().getURI().toString();
        } catch (Exception e) {
            return null;
        }
    }

    private void showTablePopupMenu(MouseEvent e) {
        int row = resultsTable.rowAtPoint(e.getPoint());
        if (row < 0) {
            return;
        }
        resultsTable.setRowSelectionInterval(row, row);

        int modelRow = resultsTable.convertRowIndexToModel(row);
        AuthorizationResult result = tableModel.getResultAt(modelRow);
        if (result == null) {
            return;
        }
        currentResult = result;

        int viewCol = resultsTable.columnAtPoint(e.getPoint());
        int modelCol = viewCol >= 0 ? resultsTable.convertColumnIndexToModel(viewCol) : -1;
        String userNameAtColumn = modelCol >= 0 ? tableModel.getUserNameForColumn(modelCol) : null;

        final HttpMessage messageToSend;
        if (userNameAtColumn != null) {
            AuthorizationResult.UserTestResult userResult =
                    result.getUserResults().get(userNameAtColumn);
            HttpMessage modified = userResult != null ? userResult.getModifiedMessage() : null;
            messageToSend = modified != null ? modified : result.getOriginalMessage();
        } else {
            messageToSend = result.getOriginalMessage();
        }

        tablePopupMenu.removeAll();

        JMenuItem sendToRequester = new JMenuItem(
                Constant.messages.getString("crimsonautorize.menu.sendToRequester"));
        sendToRequester.addActionListener(ev -> sendToRequestTab(messageToSend));
        tablePopupMenu.add(sendToRequester);

        JMenuItem copyUrlItem = new JMenuItem(
                Constant.messages.getString("crimsonautorize.menu.copyUrl"));
        copyUrlItem.addActionListener(ev -> copyUrlToClipboard(result.getOriginalMessage()));
        tablePopupMenu.add(copyUrlItem);

        tablePopupMenu.addSeparator();

        JMenuItem retestItem = new JMenuItem(
                Constant.messages.getString("crimsonautorize.menu.retest"));
        retestItem.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.retest"));
        retestItem.addActionListener(ev -> extension.retest(result));
        tablePopupMenu.add(retestItem);

        JMenuItem reviewItem = new JMenuItem(
                Constant.messages.getString("crimsonautorize.menu.editReview"));
        reviewItem.addActionListener(ev -> editReview(result));
        tablePopupMenu.add(reviewItem);

        tablePopupMenu.addSeparator();

        JMenuItem sendOriginal = new JMenuItem(
                Constant.messages.getString("crimsonautorize.menu.sendOriginal"));
        sendOriginal.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.sendOriginal"));
        sendOriginal.addActionListener(ev -> sendToRequestTab(result.getOriginalMessage()));
        tablePopupMenu.add(sendOriginal);

        if (result.getUnauthenticatedMessage() != null) {
            JMenuItem sendUnauth = new JMenuItem(
                    Constant.messages.getString("crimsonautorize.menu.sendUnauth"));
            sendUnauth.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.sendUnauth"));
            sendUnauth.addActionListener(ev -> sendToRequestTab(result.getUnauthenticatedMessage()));
            tablePopupMenu.add(sendUnauth);
        }

        for (Map.Entry<String, AuthorizationResult.UserTestResult> entry :
                result.getUserResults().entrySet()) {
            final HttpMessage modifiedMsg = entry.getValue().getModifiedMessage();
            if (modifiedMsg != null) {
                final String userName = entry.getKey();
                JMenuItem sendUser = new JMenuItem(
                        Constant.messages.getString("crimsonautorize.menu.sendModified", userName));
                sendUser.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.sendModified"));
                sendUser.addActionListener(ev -> sendToRequestTab(modifiedMsg));
                tablePopupMenu.add(sendUser);
            }
        }

        tablePopupMenu.show(resultsTable, e.getX(), e.getY());
    }

    private void sendToRequestTab(HttpMessage msg) {
        if (msg == null) {
            return;
        }
        try {
            org.parosproxy.paros.control.Control control =
                    org.parosproxy.paros.control.Control.getSingleton();
            if (control != null) {
                Object requester = control.getExtensionLoader().getExtension("ExtensionRequester");
                if (requester != null) {
                    try {
                        java.lang.reflect.Method method =
                                requester.getClass().getMethod("newRequesterPane", HttpMessage.class);
                        method.invoke(requester, msg);
                        return;
                    } catch (NoSuchMethodException ex) {
                        try {
                            java.lang.reflect.Method method =
                                    requester.getClass().getMethod(
                                            "displayMessage",
                                            org.zaproxy.zap.extension.httppanel.Message.class);
                            method.invoke(requester, msg);
                            return;
                        } catch (Exception ex2) {
                            LOGGER.debug("displayMessage failed", ex2);
                        }
                    }
                }
            }
            org.parosproxy.paros.view.View.getSingleton().getRequestPanel().setMessage(msg);
        } catch (Exception ex) {
            LOGGER.error("Failed to send message to Request tab", ex);
        }
    }

    private void copyUrlToClipboard(HttpMessage msg) {
        String url = getUrlFromMessage(msg);
        if (url != null) {
            try {
                java.awt.datatransfer.StringSelection selection =
                        new java.awt.datatransfer.StringSelection(url);
                java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                        .setContents(selection, selection);
            } catch (Exception ex) {
                LOGGER.error("Failed to copy URL to clipboard", ex);
            }
        }
    }

    // A test can bind a user to a host. Draw the host column again.
    private void repaintUsers() {
        if (configurationPanel != null) {
            configurationPanel.getUserPanel().repaint();
        }
    }

    /** Updates the status bar. Called from the EDT. */
    public void refreshStatus() {
        updateStatus();
    }

    // Tells the tester why requests or users were not tested.
    private void updateWarnings() {
        if (warningLabel == null || extension.getOptions() == null) {
            return;
        }
        List<String> warnings = new ArrayList<>();
        if (extension.isSafeModeActive()) {
            warnings.add(Constant.messages.getString("crimsonautorize.warning.safeMode"));
        }
        if (extension.getModeSkips() > 0) {
            warnings.add(Constant.messages.getString(
                    "crimsonautorize.warning.modeSkips",
                    String.valueOf(extension.getModeSkips())));
        }
        if (extension.isScopeMissing()) {
            warnings.add(Constant.messages.getString("crimsonautorize.warning.noScope"));
        }
        List<String> unbound = extension.getUsersWithoutHost();
        if (!unbound.isEmpty()) {
            warnings.add(Constant.messages.getString(
                    "crimsonautorize.warning.noHost", String.join(", ", unbound)));
        }
        if (extension.getHostSkips() > 0) {
            warnings.add(Constant.messages.getString(
                    "crimsonautorize.warning.hostSkips",
                    String.valueOf(extension.getHostSkips())));
        }
        if (extension.getDestructiveSkips() > 0) {
            warnings.add(Constant.messages.getString(
                    "crimsonautorize.warning.destructiveSkips",
                    String.valueOf(extension.getDestructiveSkips())));
        }
        if (extension.getDroppedRequests() > 0) {
            warnings.add(Constant.messages.getString(
                    "crimsonautorize.warning.dropped",
                    String.valueOf(extension.getDroppedRequests())));
        }
        warningLabel.setText(String.join("   ", warnings));
        warningLabel.setToolTipText(warnings.isEmpty() ? null : String.join(" ", warnings));
        warningLabel.setVisible(!warnings.isEmpty());
    }

    private void updateStatus() {
        if (statusLabel == null || tableModel == null) {
            return;
        }
        statusLabel.setText(Constant.messages.getString(
                "crimsonautorize.status.summary",
                String.valueOf(tableModel.getTotalCount()),
                String.valueOf(tableModel.getEnforcedCount()),
                String.valueOf(tableModel.getBypassedCount()),
                String.valueOf(tableModel.getUndeterminedCount()),
                String.valueOf(tableModel.getSkippedCount()),
                String.valueOf(tableModel.getInvalidSessionCount()),
                String.valueOf(tableModel.getDisabledCount())));
        updateWarnings();
        if (stateLabel != null) {
            boolean active = extension.isActive();
            stateLabel.setText(active
                    ? "● " + Constant.messages.getString("crimsonautorize.status.active")
                    : "○ " + Constant.messages.getString("crimsonautorize.status.idle"));
            stateLabel.setForeground(active
                    ? new Color(0, 140, 60)
                    : UIManager.getColor("Label.disabledForeground"));
        }
    }

    public ResultsTableModel getTableModel() {
        return tableModel;
    }

    /** Returns results currently visible after filters/sorting, in view order. */
    private List<AuthorizationResult> getFilteredResults() {
        Set<AuthorizationResult> visible = new LinkedHashSet<>();
        for (int viewRow = 0; viewRow < resultsTable.getRowCount(); viewRow++) {
            int modelRow = resultsTable.convertRowIndexToModel(viewRow);
            AuthorizationResult result = tableModel.getResultAt(modelRow);
            if (result != null) {
                visible.add(result);
            }
        }
        return new ArrayList<>(visible);
    }

    /** Replaces table contents when loading saved results. */
    public void setResults(List<AuthorizationResult> results) {
        tableModel.replaceAllResults(results);
        originalViewer.clear();
        if (unauthenticatedViewer != null) {
            unauthenticatedViewer.clear();
        }
        for (HttpMessageViewer viewer : userViewers.values()) {
            viewer.clear();
        }
        currentResult = null;
        clearButton.setEnabled(tableModel.getRowCount() > 0);
        exportButton.setEnabled(tableModel.getRowCount() > 0);
        autoScrollEnabled = true;
        if (autoScrollCheckBox != null) {
            autoScrollCheckBox.setSelected(true);
        }
        applyFilter();
        updateStatus();
        updateFilterSummary();
        updateEmptyState();
        if (coveragePanel != null) coveragePanel.refresh();
    }

    /** Opens a dialog to edit manual verdict and notes for a result. */
    private void editReview(AuthorizationResult result) {
        JComboBox<ReviewVerdict> verdictCombo = new JComboBox<>(ReviewVerdict.values());
        verdictCombo.setSelectedItem(result.getManualVerdict());
        javax.swing.JTextArea notesArea = new javax.swing.JTextArea(result.getNotes(), 4, 40);
        notesArea.setLineWrap(true);
        notesArea.setWrapStyleWord(true);
        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.gridx = 0;
        gbc.gridy = 0;
        panel.add(new JLabel(Constant.messages.getString("crimsonautorize.review.verdict")), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.weightx = 1;
        panel.add(verdictCombo, gbc);
        gbc.gridx = 0;
        gbc.gridy = 1;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(new JLabel(Constant.messages.getString("crimsonautorize.review.notes")), gbc);
        gbc.gridx = 1;
        gbc.fill = GridBagConstraints.BOTH;
        gbc.weightx = 1;
        gbc.weighty = 1;
        panel.add(new JScrollPane(notesArea), gbc);

        int choice = JOptionPane.showConfirmDialog(
                this,
                panel,
                Constant.messages.getString("crimsonautorize.review.title"),
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE);
        if (choice == JOptionPane.OK_OPTION) {
            result.setManualVerdict((ReviewVerdict) verdictCombo.getSelectedItem());
            result.setNotes(notesArea.getText());
            tableModel.refreshResultMetadata(result);
            updateStatus();
            applyFilter();
            updateFilterSummary();
            updateEmptyState();
        }
    }

    private void saveResultsToFile() {
        List<AuthorizationResult> all = tableModel.getAllResults();
        if (all.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.dialog.export.error.noResults"),
                    Constant.messages.getString("crimsonautorize.button.saveResults"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        // The file holds live cookies and tokens. Tell the user before the save.
        if (JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString("crimsonautorize.dialog.save.secrets"),
                        Constant.messages.getString("crimsonautorize.button.saveResults"),
                        JOptionPane.OK_CANCEL_OPTION,
                        JOptionPane.WARNING_MESSAGE)
                != JOptionPane.OK_OPTION) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                "Crimson Authorizer results (*.json)", "json"));
        chooser.setSelectedFile(new File("crimsonauthorizer_results.json"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        if (!file.getName().toLowerCase().endsWith(".json")) {
            file = new File(file.getAbsolutePath() + ".json");
        }
        final File target = file;
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                ResultsPersistenceService.save(all, target);
                return null;
            }

            @Override
            protected void done() {
                try {
                    get();
                    JOptionPane.showMessageDialog(
                            CrimsonAutorizePanel.this,
                            Constant.messages.getString(
                                    "crimsonautorize.dialog.export.success", target.getName()),
                            Constant.messages.getString("crimsonautorize.button.saveResults"),
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showFileError(ex);
                }
            }
        }.execute();
    }

    private void loadResultsFromFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                "Crimson Authorizer results (*.json)", "json"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        final File file = chooser.getSelectedFile();
        new SwingWorker<List<AuthorizationResult>, Void>() {
            @Override
            protected List<AuthorizationResult> doInBackground() throws Exception {
                return ResultsPersistenceService.load(file);
            }

            @Override
            protected void done() {
                try {
                    List<AuthorizationResult> loaded = get();
                    com.crimsonwall.crimsonauthorizer.RunComparisonService.Summary comparison =
                            com.crimsonwall.crimsonauthorizer.RunComparisonService.compare(
                                    tableModel.getAllResults(), loaded);
                    extension.replaceResults(loaded);
                    JOptionPane.showMessageDialog(
                            CrimsonAutorizePanel.this,
                            Constant.messages.getString(
                                    "crimsonautorize.results.loaded",
                                    String.valueOf(loaded.size()),
                                    file.getName())
                                    + "\n" + comparison.describe(),
                            Constant.messages.getString("crimsonautorize.button.loadResults"),
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    showFileError(ex);
                }
            }
        }.execute();
    }

    private void showFileError(Exception ex) {
        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
        JOptionPane.showMessageDialog(
                this,
                cause.getMessage() != null ? cause.getMessage() : cause.toString(),
                Constant.messages.getString("crimsonautorize.dialog.export.title"),
                JOptionPane.ERROR_MESSAGE);
    }

    /** Start/Stop button listener. */
    private class StartStopListener implements ActionListener {
        @Override
        public void actionPerformed(ActionEvent e) {
            if (startStopButton.isSelected()) {
                if (!testingConsentGiven) {
                    int confirm = JOptionPane.showConfirmDialog(
                            CrimsonAutorizePanel.this,
                            Constant.messages.getString("crimsonautorize.start.consent"),
                            Constant.messages.getString("crimsonautorize.start.consent.title"),
                            JOptionPane.YES_NO_OPTION,
                            JOptionPane.WARNING_MESSAGE);
                    if (confirm != JOptionPane.YES_OPTION) {
                        startStopButton.setSelected(false);
                        return;
                    }
                    testingConsentGiven = true;
                }
                extension.startTesting();
                mainTabs.setSelectedIndex(0);
                List<String> unbound = extension.getUsersWithoutHost();
                if (!unbound.isEmpty()) {
                    JOptionPane.showMessageDialog(
                            CrimsonAutorizePanel.this,
                            Constant.messages.getString(
                                    "crimsonautorize.warning.noHost", String.join(", ", unbound)),
                            Constant.messages.getString("crimsonautorize.warning.title"),
                            JOptionPane.WARNING_MESSAGE);
                }
            } else {
                extension.stopTesting();
            }
        }
    }

    /** Export button listener. */
    private class ExportListener implements ActionListener {
        @Override
        public void actionPerformed(ActionEvent e) {
            List<AuthorizationResult> visibleResults = getFilteredResults();
            if (visibleResults.isEmpty()) {
                JOptionPane.showMessageDialog(
                        CrimsonAutorizePanel.this,
                        Constant.messages.getString("crimsonautorize.dialog.export.error.noResults"),
                        Constant.messages.getString("crimsonautorize.dialog.export.title"),
                        JOptionPane.WARNING_MESSAGE);
                return;
            }

            String[] options = {
                Constant.messages.getString("crimsonautorize.export.csv"),
                Constant.messages.getString("crimsonautorize.export.html"),
                Constant.messages.getString("crimsonautorize.export.json"),
                Constant.messages.getString("crimsonautorize.export.sarif"),
                Constant.messages.getString("crimsonautorize.export.junit")
            };
            int choice = JOptionPane.showOptionDialog(
                    CrimsonAutorizePanel.this,
                    Constant.messages.getString("crimsonautorize.dialog.export.prompt"),
                    Constant.messages.getString("crimsonautorize.dialog.export.title"),
                    JOptionPane.DEFAULT_OPTION,
                    JOptionPane.QUESTION_MESSAGE,
                    null,
                    options,
                    options[0]);
            if (choice < 0 || choice > 4) {
                return;
            }

            String extensionName = choice == 0 ? "csv" : choice == 1 ? "html"
                    : choice == 2 ? "json" : choice == 3 ? "sarif" : "xml";
            JFileChooser chooser = new JFileChooser();
            chooser.setSelectedFile(new File("crimsonautorizer_results." + extensionName));
            if (chooser.showSaveDialog(CrimsonAutorizePanel.this) != JFileChooser.APPROVE_OPTION) {
                return;
            }
            File file = chooser.getSelectedFile();
            if (file.exists()) {
                int overwrite = JOptionPane.showConfirmDialog(
                        CrimsonAutorizePanel.this,
                        Constant.messages.getString("crimsonautorize.dialog.export.overwrite", file.getName()),
                        Constant.messages.getString("crimsonautorize.dialog.export.title"),
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE);
                if (overwrite != JOptionPane.YES_OPTION) {
                    return;
                }
            }
            final int format = choice;
            new SwingWorker<Void, Void>() {
                @Override
                protected Void doInBackground() throws Exception {
                    if (format == 0) {
                        ResultsExportService.exportToCsv(visibleResults, file);
                    } else if (format == 1) {
                        ResultsExportService.exportToHtml(visibleResults, file);
                    } else if (format == 2) {
                        ResultsExportService.exportToJson(visibleResults, file);
                    } else if (format == 3) {
                        ResultsExportService.exportToSarif(visibleResults, file);
                    } else {
                        ResultsExportService.exportToJunit(visibleResults, file);
                    }
                    return null;
                }

                @Override
                protected void done() {
                    try {
                        get();
                        JOptionPane.showMessageDialog(
                                CrimsonAutorizePanel.this,
                                Constant.messages.getString(
                                        "crimsonautorize.dialog.export.success", file.getName()),
                                Constant.messages.getString("crimsonautorize.dialog.export.title"),
                                JOptionPane.INFORMATION_MESSAGE);
                    } catch (Exception ex) {
                        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                        JOptionPane.showMessageDialog(
                                CrimsonAutorizePanel.this,
                                Constant.messages.getString(
                                        "crimsonautorize.dialog.export.error.failed",
                                        cause.getMessage()),
                                Constant.messages.getString("crimsonautorize.dialog.export.title"),
                                JOptionPane.ERROR_MESSAGE);
                    }
                }
            }.execute();
        }
    }
}
