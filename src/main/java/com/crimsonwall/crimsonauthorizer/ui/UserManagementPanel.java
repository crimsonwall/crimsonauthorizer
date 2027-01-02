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
import java.awt.event.ActionListener;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToolBar;
import javax.swing.ListSelectionModel;
import javax.swing.SwingWorker;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableModel;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import com.crimsonwall.crimsonauthorizer.AuthCredentials;
import com.crimsonwall.crimsonauthorizer.CredentialCrypto;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule.RuleType;
import com.crimsonwall.crimsonauthorizer.MatchReplaceRule;
import com.crimsonwall.crimsonauthorizer.SessionValidator;
import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;

/** UI panel for managing test users and their credentials. */
public final class UserManagementPanel extends JPanel {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(UserManagementPanel.class);

    private final UsersTableModel usersTableModel;
    private final JTable usersTable;
    private final transient CrimsonAutorizeOptions options;
    private transient Runnable usersChangedCallback;
    private transient UserRenameCallback userRenameCallback;

    private JButton editButton;
    private JButton removeButton;
    private JButton duplicateButton;
    private JButton renameButton;

    /** Callback for handling user renames across results. */
    public interface UserRenameCallback {
        void renameUser(String oldName, String newName);
    }

    public UserManagementPanel() {
        this(null);
    }

    public UserManagementPanel(CrimsonAutorizeOptions options) {
        this.options = options;
        setLayout(new BorderLayout(10, 10));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel topPanel = new JPanel(new BorderLayout(5, 5));
        topPanel.add(createToolbar(), BorderLayout.NORTH);

        usersTableModel = new UsersTableModel();
        usersTableModel.setOnEnabledChanged(this::handleEnabledChanged);
        usersTable = new JTable(usersTableModel);
        usersTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        usersTable.getTableHeader().setReorderingAllowed(false);

        usersTable.getColumnModel().getColumn(0).setPreferredWidth(110);
        usersTable.getColumnModel().getColumn(1).setPreferredWidth(60);
        usersTable.getColumnModel().getColumn(2).setPreferredWidth(360);
        usersTable.getColumnModel().getColumn(3).setPreferredWidth(110);
        usersTable.getColumnModel().getColumn(4).setPreferredWidth(130);
        usersTable.getColumnModel().getColumn(5).setPreferredWidth(200);

        usersTable.getColumnModel().getColumn(2).setCellRenderer(new HeadersCellRenderer());

        usersTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                updateButtonStates();
            }
        });

        usersTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && usersTable.columnAtPoint(e.getPoint()) != 1) {
                    editUser();
                }
            }
        });
        usersTable.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_DELETE) {
                    removeUser();
                } else if (e.getKeyCode() == KeyEvent.VK_ENTER) {
                    editUser();
                }
            }
        });

        JScrollPane usersScrollPane = new JScrollPane(usersTable);
        usersScrollPane.setBorder(BorderFactory.createTitledBorder(
                Constant.messages.getString("crimsonautorize.users.title")));
        topPanel.add(usersScrollPane, BorderLayout.CENTER);

        if (options != null) {
            usersTableModel.setUsers(options.getUsers());
        }
        add(topPanel, BorderLayout.NORTH);

        JLabel note = new JLabel(Constant.messages.getString("crimsonautorize.users.note"));
        note.setBorder(BorderFactory.createEmptyBorder(6, 4, 4, 4));
        note.setForeground(javax.swing.UIManager.getColor("Label.disabledForeground"));
        add(note, BorderLayout.SOUTH);
    }

    private JPanel createToolbar() {
        JPanel toolbar = new JPanel(new BorderLayout());
        toolbar.setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 4));

        JToolBar actionsBar = new JToolBar();
        actionsBar.setFloatable(false);

        JButton addButton = new JButton(Constant.messages.getString("crimsonautorize.users.add"));
        editButton = new JButton(Constant.messages.getString("crimsonautorize.users.edit"));
        removeButton = new JButton(Constant.messages.getString("crimsonautorize.users.remove"));
        duplicateButton = new JButton(Constant.messages.getString("crimsonautorize.users.duplicate"));
        renameButton = new JButton(Constant.messages.getString("crimsonautorize.users.rename"));

        addButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.addUser"));
        editButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.editUser"));
        removeButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.removeUser"));
        duplicateButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.duplicateUser"));
        renameButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.renameUser"));

        addButton.addActionListener(e -> addUser());
        editButton.addActionListener(e -> editUser());
        removeButton.addActionListener(e -> removeUser());
        duplicateButton.addActionListener(e -> duplicateUser());
        renameButton.addActionListener(e -> renameUser());

        actionsBar.add(addButton);
        actionsBar.addSeparator();
        actionsBar.add(editButton);
        actionsBar.add(removeButton);
        actionsBar.add(duplicateButton);
        actionsBar.add(renameButton);
        actionsBar.addSeparator();

        JButton importButton = new JButton(Constant.messages.getString("crimsonautorize.users.import"));
        JButton exportButton = new JButton(Constant.messages.getString("crimsonautorize.users.export"));
        importButton.setToolTipText(Constant.messages.getString("crimsonautorize.users.import.tooltip"));
        exportButton.setToolTipText(Constant.messages.getString("crimsonautorize.users.export.tooltip"));
        importButton.addActionListener(e -> importUsers());
        exportButton.addActionListener(e -> exportUsers());
        actionsBar.add(importButton);
        actionsBar.add(exportButton);

        toolbar.add(actionsBar, BorderLayout.CENTER);
        return toolbar;
    }

    private void handleEnabledChanged() {
        notifyUsersChanged();
    }

    private void updateButtonStates() {
        boolean hasSelection = usersTable.getSelectedRow() >= 0;
        editButton.setEnabled(hasSelection);
        removeButton.setEnabled(hasSelection);
        duplicateButton.setEnabled(hasSelection);
        renameButton.setEnabled(hasSelection);
    }

    private Set<String> reservedNames(String excludeName) {
        Set<String> names = new LinkedHashSet<>();
        for (AuthCredentials existing : usersTableModel.getUsers()) {
            if (excludeName == null || !existing.getUserName().equals(excludeName)) {
                names.add(existing.getUserName());
            }
        }
        return names;
    }

    /** Opens the Add User dialog. */
    public void addUser() {
        showAddUserDialog(null, null);
    }

    /**
     * Opens the Add User dialog prefilled with raw headers extracted from a captured request.
     */
    public void addUserFromRequest(HttpMessage msg) {
        if (msg == null || msg.getRequestHeader() == null) {
            addUser();
            return;
        }
        String host = null;
        try {
            host = msg.getRequestHeader().getURI().getHost();
        } catch (Exception e) {
            LOGGER.debug("Cannot read the host of the request", e);
        }
        StringBuilder raw = new StringBuilder();
        for (HttpHeaderField field : msg.getRequestHeader().getHeaders()) {
            String name = field.getName();
            if (name == null || !isCredentialHeader(name)) {
                continue;
            }
            raw.append(name).append(": ").append(field.getValue()).append("\n");
        }
        if (raw.length() == 0) {
            addUser();
            return;
        }
        showAddUserDialog(raw.toString(), host);
    }

    // Only headers that can identify a user. Other headers cause skips or wrong results.
    static boolean isCredentialHeader(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.contains("csrf") || lower.contains("xsrf")) {
            return false;
        }
        return lower.equals("cookie")
                || lower.contains("auth")
                || lower.contains("api-key")
                || lower.contains("apikey")
                || lower.contains("token")
                || lower.contains("session")
                || lower.contains("secret")
                // Names such as X-Access-Key. These two other uses are not credentials.
                || (lower.contains("key")
                        && !lower.startsWith("sec-websocket")
                        && !lower.contains("idempotency"));
    }

    private void showAddUserDialog(String prefillRawHeaders, String sourceHost) {
        UserDialog dialog = new UserDialog(
                this,
                Constant.messages.getString("crimsonautorize.dialog.addUser.title"),
                null,
                reservedNames(null),
                prefillRawHeaders);
        // Show the host of the source request. The tester can change it.
        dialog.setHosts(sourceHost);
        dialog.setVisible(true);

        AuthCredentials creds = dialog.getCredentials();
        if (creds != null) {
            usersTableModel.addUser(creds);
            if (options != null) {
                options.addUser(creds);
            }
            int newIndex = usersTableModel.getRowCount() - 1;
            usersTable.setRowSelectionInterval(newIndex, newIndex);
            notifyUsersChanged();
            warnIfDuplicateTokens();
        }
    }

    private void removeUser() {
        int idx = usersTable.getSelectedRow();
        if (idx < 0) {
            JOptionPane.showMessageDialog(this,
                    Constant.messages.getString("crimsonautorize.users.error.noSelection"),
                    Constant.messages.getString("crimsonautorize.users.error.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        AuthCredentials creds = usersTableModel.getUserAt(idx);
        String userName = creds != null ? creds.getUserName() : "";

        int confirm = JOptionPane.showConfirmDialog(
                this,
                Constant.messages.getString("crimsonautorize.dialog.removeUser.message", userName),
                Constant.messages.getString("crimsonautorize.dialog.removeUser.title"),
                JOptionPane.YES_NO_OPTION);
        if (confirm == JOptionPane.YES_OPTION) {
            usersTableModel.removeUser(idx);
            if (options != null) {
                options.removeUser(userName);
            }
            int rowCount = usersTableModel.getRowCount();
            if (rowCount > 0) {
                int newIdx = Math.min(idx, rowCount - 1);
                usersTable.setRowSelectionInterval(newIdx, newIdx);
            }
            notifyUsersChanged();
        }
    }

    private void duplicateUser() {
        int idx = usersTable.getSelectedRow();
        if (idx < 0) {
            JOptionPane.showMessageDialog(this,
                    Constant.messages.getString("crimsonautorize.users.error.noSelection"),
                    Constant.messages.getString("crimsonautorize.users.error.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        AuthCredentials originalCreds = usersTableModel.getUserAt(idx);
        if (originalCreds == null) {
            return;
        }

        Set<String> names = reservedNames(null);
        String name;
        while (true) {
            name = (String) JOptionPane.showInputDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.dialog.duplicateUser.prompt"),
                    Constant.messages.getString("crimsonautorize.dialog.duplicateUser.title"),
                    JOptionPane.PLAIN_MESSAGE,
                    null, null, originalCreds.getUserName() + " (copy)");
            if (name == null) {
                return;
            }
            name = name.trim();
            if (name.isEmpty()) {
                continue;
            }
            if (names.contains(name)) {
                JOptionPane.showMessageDialog(
                        this,
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.duplicateUser"),
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.validation"),
                        JOptionPane.ERROR_MESSAGE);
                continue;
            }
            break;
        }

        AuthCredentials newCreds = new AuthCredentials(originalCreds);
        newCreds.setUserName(name);
        usersTableModel.addUser(newCreds);
        if (options != null) {
            options.addUser(newCreds);
        }
        int newIndex = usersTableModel.getRowCount() - 1;
        usersTable.setRowSelectionInterval(newIndex, newIndex);
        notifyUsersChanged();
    }

    private void renameUser() {
        int idx = usersTable.getSelectedRow();
        if (idx < 0) {
            JOptionPane.showMessageDialog(this,
                    Constant.messages.getString("crimsonautorize.users.error.noSelection"),
                    Constant.messages.getString("crimsonautorize.users.error.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        AuthCredentials creds = usersTableModel.getUserAt(idx);
        if (creds == null) {
            return;
        }

        String oldName = creds.getUserName();
        Set<String> names = reservedNames(oldName);
        String newName;
        while (true) {
            newName = (String) JOptionPane.showInputDialog(
                    this,
                    Constant.messages.getString("crimsonautorize.dialog.renameUser.prompt"),
                    Constant.messages.getString("crimsonautorize.dialog.renameUser.title"),
                    JOptionPane.PLAIN_MESSAGE,
                    null, null, oldName);
            if (newName == null) {
                return;
            }
            newName = newName.trim();
            if (newName.isEmpty()) {
                continue;
            }
            if (names.contains(newName)) {
                JOptionPane.showMessageDialog(
                        this,
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.duplicateUser"),
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.validation"),
                        JOptionPane.ERROR_MESSAGE);
                continue;
            }
            break;
        }
        if (newName.equals(oldName)) {
            return;
        }

        if (options != null) {
            options.removeUser(oldName);
        }
        creds.setUserName(newName);
        if (options != null) {
            options.addUser(creds);
        }
        usersTableModel.fireTableRowsUpdated(idx, idx);
        if (userRenameCallback != null) {
            userRenameCallback.renameUser(oldName, newName);
        }
        notifyUsersChanged();
    }

    private void editUser() {
        int idx = usersTable.getSelectedRow();
        if (idx < 0) {
            JOptionPane.showMessageDialog(this,
                    Constant.messages.getString("crimsonautorize.users.error.noSelection"),
                    Constant.messages.getString("crimsonautorize.users.error.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        AuthCredentials originalCreds = usersTableModel.getUserAt(idx);
        if (originalCreds == null) {
            return;
        }

        String oldName = originalCreds.getUserName();
        UserDialog dialog = new UserDialog(
                this,
                Constant.messages.getString("crimsonautorize.dialog.editUser.title"),
                originalCreds,
                reservedNames(oldName),
                null);
        dialog.setVisible(true);

        AuthCredentials updatedCreds = dialog.getCredentials();
        if (updatedCreds != null) {
            // A test can bind the user while the dialog is open. Keep that host.
            if (!dialog.hostsChanged()) {
                updatedCreds.setAllowedHosts(String.join(", ", originalCreds.getAllowedHosts()));
            }
            String newName = updatedCreds.getUserName();
            boolean renamed = !oldName.equals(newName);
            if (renamed && options != null) {
                options.removeUser(oldName);
            }
            originalCreds.copyFrom(updatedCreds);
            if (renamed && options != null) {
                options.addUser(originalCreds);
            }
            usersTableModel.fireTableRowsUpdated(idx, idx);
            if (renamed && userRenameCallback != null) {
                userRenameCallback.renameUser(oldName, newName);
            }
            notifyUsersChanged();
            warnIfDuplicateTokens();
        }
    }

    public List<AuthCredentials> getUsers() {
        return usersTableModel.getUsers();
    }

    public void setUsers(List<AuthCredentials> users) {
        int selected = usersTable.getSelectedRow();
        usersTableModel.setUsers(users);
        if (selected >= 0 && selected < usersTable.getRowCount()) {
            usersTable.setRowSelectionInterval(selected, selected);
        }
        updateButtonStates();
    }

    public void setUsersChangedCallback(Runnable callback) {
        this.usersChangedCallback = callback;
    }

    public void setUserRenameCallback(UserRenameCallback callback) {
        this.userRenameCallback = callback;
    }

    private void notifyUsersChanged() {
        if (usersChangedCallback != null) {
            usersChangedCallback.run();
        }
    }

    /**
     * Warns if any two different users share an identical non-empty header value for the same
     * header name (case-insensitive).
     */
    private void warnIfDuplicateTokens() {
        List<AuthCredentials> allUsers = usersTableModel.getUsers();

        Map<String, Map<String, List<String>>> headerValueUsers = new LinkedHashMap<>();
        for (AuthCredentials user : allUsers) {
            for (AuthCredentials.HeaderEntry header : user.getHeaders()) {
                String value = header.getValue();
                if (value == null || value.trim().isEmpty()) {
                    continue;
                }
                String headerKey = header.getName() == null
                        ? ""
                        : header.getName().toLowerCase(Locale.ROOT);
                headerValueUsers
                        .computeIfAbsent(headerKey, k -> new LinkedHashMap<>())
                        .computeIfAbsent(value, k -> new ArrayList<>())
                        .add(user.getUserName());
            }
        }

        List<String> warnings = new ArrayList<>();
        for (Map.Entry<String, Map<String, List<String>>> headerEntry : headerValueUsers.entrySet()) {
            for (Map.Entry<String, List<String>> valueEntry : headerEntry.getValue().entrySet()) {
                Set<String> userNames = new LinkedHashSet<>(valueEntry.getValue());
                if (userNames.size() > 1) {
                    warnings.add(Constant.messages.getString(
                            "crimsonautorize.warning.duplicateToken.item",
                            headerEntry.getKey(),
                            String.join(", ", userNames)));
                }
            }
        }

        if (warnings.isEmpty()) {
            return;
        }

        StringBuilder msg = new StringBuilder(
                Constant.messages.getString("crimsonautorize.warning.duplicateToken.header"));
        msg.append("\n\n");
        for (String w : warnings) {
            msg.append(w).append("\n");
        }
        msg.append("\n");
        msg.append(Constant.messages.getString("crimsonautorize.warning.duplicateToken.footer"));
        JOptionPane.showMessageDialog(
                this,
                msg.toString(),
                Constant.messages.getString("crimsonautorize.warning.duplicateToken.title"),
                JOptionPane.WARNING_MESSAGE);
    }

    // --- User Profile Import/Export ---

    private void exportUsers() {
        List<AuthCredentials> users = usersTableModel.getUsers();
        if (users.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    Constant.messages.getString("crimsonautorize.users.export.empty"),
                    Constant.messages.getString("crimsonautorize.users.export"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        int confirm = JOptionPane.showConfirmDialog(this,
                Constant.messages.getString("crimsonautorize.users.export.warning"),
                Constant.messages.getString("crimsonautorize.users.export.warning.title"),
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (confirm != JOptionPane.YES_OPTION) {
            return;
        }

        int encryptChoice = JOptionPane.showConfirmDialog(this,
                "Encrypt exported profiles with a passphrase? (Recommended)",
                Constant.messages.getString("crimsonautorize.users.export"),
                JOptionPane.YES_NO_CANCEL_OPTION,
                JOptionPane.QUESTION_MESSAGE);
        if (encryptChoice == JOptionPane.CANCEL_OPTION || encryptChoice == JOptionPane.CLOSED_OPTION) {
            return;
        }
        String passphrase = null;
        if (encryptChoice == JOptionPane.YES_OPTION) {
            passphrase = promptPassphrase(this, true);
            if (passphrase == null || passphrase.isEmpty()) {
                return;
            }
        }
        final String exportPassphrase = passphrase;

        JFileChooser chooser = new JFileChooser();
        chooser.setFileFilter(new FileNameExtensionFilter("JSON files (*.json)", "json"));
        chooser.setSelectedFile(new File("crimsonauthorizer_users.json"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            File file = chooser.getSelectedFile();
            if (!file.getName().toLowerCase().endsWith(".json")) {
                file = new File(file.getAbsolutePath() + ".json");
            }
            try {
                exportUsersToFile(users, file, exportPassphrase);
                JOptionPane.showMessageDialog(this,
                        Constant.messages.getString("crimsonautorize.users.export.success",
                                users.size(), file.getName()),
                        Constant.messages.getString("crimsonautorize.users.export"),
                        JOptionPane.INFORMATION_MESSAGE);
            } catch (IOException e) {
                LOGGER.error("Failed to export users", e);
                JOptionPane.showMessageDialog(this,
                        Constant.messages.getString("crimsonautorize.users.export.error",
                                e.getMessage()),
                        Constant.messages.getString("crimsonautorize.users.import.error.title"),
                        JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void importUsers() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileFilter(new FileNameExtensionFilter("JSON files (*.json)", "json"));
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            File file = chooser.getSelectedFile();
            try {
                List<AuthCredentials> imported = importUsersFromFile(file);
                if (imported.isEmpty()) {
                    JOptionPane.showMessageDialog(this,
                            Constant.messages.getString("crimsonautorize.users.import.error.invalidFile"),
                            Constant.messages.getString("crimsonautorize.users.import.error.title"),
                            JOptionPane.WARNING_MESSAGE);
                    return;
                }

                boolean replace = false;
                if (!usersTableModel.getUsers().isEmpty()) {
                    String[] options = {"Merge", "Replace", "Cancel"};
                    int choice = JOptionPane.showOptionDialog(
                            this,
                            Constant.messages.getString("crimsonautorize.users.import.modePrompt"),
                            Constant.messages.getString("crimsonautorize.users.import"),
                            JOptionPane.DEFAULT_OPTION,
                            JOptionPane.QUESTION_MESSAGE,
                            null,
                            options,
                            options[0]);
                    if (choice == 2 || choice == JOptionPane.CLOSED_OPTION) {
                        return;
                    }
                    replace = choice == 1;
                }

                if (replace) {
                    if (options != null) {
                        for (AuthCredentials existing : new ArrayList<>(options.getUsers())) {
                            options.removeUser(existing.getUserName());
                        }
                    }
                    usersTableModel.setUsers(new ArrayList<>());
                }

                int added = 0;
                for (AuthCredentials creds : imported) {
                    boolean exists = false;
                    for (AuthCredentials existing : usersTableModel.getUsers()) {
                        if (existing.getUserName().equals(creds.getUserName())) {
                            exists = true;
                            break;
                        }
                    }
                    if (!exists) {
                        usersTableModel.addUser(creds);
                        if (options != null) {
                            options.addUser(creds);
                        }
                        added++;
                    }
                }

                notifyUsersChanged();
                JOptionPane.showMessageDialog(this,
                        Constant.messages.getString("crimsonautorize.users.import.success",
                                added, file.getName()),
                        Constant.messages.getString("crimsonautorize.users.import"),
                        JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception e) {
                LOGGER.error("Failed to import users", e);
                JOptionPane.showMessageDialog(this,
                        Constant.messages.getString("crimsonautorize.users.import.error.readFailed",
                                e.getMessage()),
                        Constant.messages.getString("crimsonautorize.users.import.error.title"),
                        JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private static void exportUsersToFile(
            List<AuthCredentials> users, File file, String passphrase) throws IOException {
        JSONArray arr = new JSONArray();
        for (AuthCredentials user : users) {
            arr.add(serializeUser(user));
        }
        String content = arr.toString(2);
        if (passphrase != null && !passphrase.isEmpty()) {
            try {
                content = CredentialCrypto.encrypt(content, passphrase);
            } catch (Exception e) {
                throw new IOException("Encryption failed: " + e.getMessage(), e);
            }
        }
        try (OutputStream os = new BufferedOutputStream(new FileOutputStream(file))) {
            os.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static String promptPassphrase(Component parent, boolean confirm) {
        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.gridx = 0;
        gbc.gridy = 0;
        panel.add(new JLabel("Passphrase:"), gbc);
        gbc.gridx = 1;
        javax.swing.JPasswordField first = new javax.swing.JPasswordField(20);
        panel.add(first, gbc);
        javax.swing.JPasswordField second = null;
        if (confirm) {
            gbc.gridx = 0;
            gbc.gridy = 1;
            panel.add(new JLabel("Confirm passphrase:"), gbc);
            gbc.gridx = 1;
            second = new javax.swing.JPasswordField(20);
            panel.add(second, gbc);
        }
        int choice = JOptionPane.showConfirmDialog(
                parent, panel, "Profile Encryption", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            return null;
        }
        String pass = new String(first.getPassword());
        if (confirm && !pass.equals(new String(second.getPassword()))) {
            JOptionPane.showMessageDialog(
                    parent, "Passphrases do not match.", "Profile Encryption", JOptionPane.ERROR_MESSAGE);
            return null;
        }
        return pass;
    }

    private static List<AuthCredentials> importUsersFromFile(File file) throws IOException {
        byte[] bytes;
        try (InputStream is = new BufferedInputStream(new FileInputStream(file))) {
            bytes = is.readAllBytes();
        }

        String content = new String(bytes, StandardCharsets.UTF_8);
        if (CredentialCrypto.isEncryptedEnvelope(content)) {
            String passphrase = promptPassphrase(
                    javax.swing.JOptionPane.getFrameForComponent(null), false);
            if (passphrase == null) {
                throw new IOException("Import cancelled");
            }
            try {
                content = CredentialCrypto.decrypt(content, passphrase);
            } catch (Exception e) {
                throw new IOException("Unable to decrypt profile file (wrong passphrase?)", e);
            }
        }
        JSONArray arr = JSONArray.fromObject(content);
        List<AuthCredentials> users = new ArrayList<>();
        for (Object obj : arr) {
            if (!(obj instanceof JSONObject)) {
                continue;
            }
            try {
                users.add(deserializeUser((JSONObject) obj));
            } catch (Exception e) {
                LOGGER.warn("Skipping invalid user entry in import file", e);
            }
        }
        return users;
    }

    private static JSONObject serializeUser(AuthCredentials user) {
        JSONObject json = new JSONObject();
        json.put("userName", user.getUserName());
        json.put("enabled", user.isEnabled());
        json.put("validationEnabled", user.isValidationEnabled());
        json.put("validationUrl", user.getValidationUrl());
        json.put("validationMatchRegex", user.getValidationMatchRegex());

        JSONArray headers = new JSONArray();
        for (AuthCredentials.HeaderEntry h : user.getHeaders()) {
            JSONObject hj = new JSONObject();
            hj.put("name", h.getName());
            hj.put("value", h.getValue());
            headers.add(hj);
        }
        json.put("headers", headers);
        JSONArray hosts = new JSONArray();
        hosts.addAll(user.getAllowedHosts());
        json.put("allowedHosts", hosts);

        JSONArray detectorRules = new JSONArray();
        for (EnforcementDetectorRule rule : user.getDetectorRules()) {
            JSONObject rj = new JSONObject();
            rj.put("type", rule.getType().name());
            rj.put("pattern", rule.getPattern());
            rj.put("enabled", rule.isEnabled());
            rj.put("regexCaseSensitive", rule.isRegexCaseSensitive());
            detectorRules.add(rj);
        }
        json.put("detectorRules", detectorRules);

        JSONArray matchReplaceRules = new JSONArray();
        for (MatchReplaceRule rule : user.getMatchReplaceRules()) {
            JSONObject rj = new JSONObject();
            rj.put("target", rule.getTarget().name());
            rj.put("matchPattern", rule.getMatchPattern());
            rj.put("replacePattern", rule.getReplacePattern());
            rj.put("enabled", rule.isEnabled());
            rj.put("regexCaseSensitive", rule.isRegexCaseSensitive());
            matchReplaceRules.add(rj);
        }
        json.put("matchReplaceRules", matchReplaceRules);

        return json;
    }

    private static AuthCredentials deserializeUser(JSONObject json) {
        AuthCredentials user = new AuthCredentials(json.optString("userName", "User"));
        user.setEnabled(json.optBoolean("enabled", true));
        user.setValidationEnabled(json.optBoolean("validationEnabled", false));
        user.setValidationUrl(json.optString("validationUrl", ""));
        user.setValidationMatchRegex(json.optString("validationMatchRegex", ""));

        JSONArray headers = json.optJSONArray("headers");
        if (headers != null) {
            for (Object obj : headers) {
                if (!(obj instanceof JSONObject)) {
                    continue;
                }
                JSONObject hj = (JSONObject) obj;
                String name = hj.optString("name", "");
                String value = hj.optString("value", "");
                if (!name.isEmpty() && AuthCredentials.isValidHeaderName(name)) {
                    user.addHeader(name, value);
                }
            }
        }

        JSONArray hosts = json.optJSONArray("allowedHosts");
        if (hosts != null) {
            for (Object host : hosts) {
                user.addAllowedHost(String.valueOf(host));
            }
        }

        JSONArray detectorRules = json.optJSONArray("detectorRules");
        if (detectorRules != null) {
            for (Object obj : detectorRules) {
                if (!(obj instanceof JSONObject)) {
                    continue;
                }
                JSONObject rj = (JSONObject) obj;
                RuleType type;
                try {
                    type = RuleType.valueOf(rj.optString("type", "BODY_CONTAINS"));
                } catch (IllegalArgumentException e) {
                    type = RuleType.BODY_CONTAINS;
                }
                user.addDetectorRule(new EnforcementDetectorRule(
                        type,
                        rj.optString("pattern", ""),
                        rj.optBoolean("enabled", true),
                        rj.optBoolean("regexCaseSensitive", false)));
            }
        }

        JSONArray matchReplaceRules = json.optJSONArray("matchReplaceRules");
        if (matchReplaceRules != null) {
            for (Object obj : matchReplaceRules) {
                if (!(obj instanceof JSONObject)) {
                    continue;
                }
                JSONObject rj = (JSONObject) obj;
                MatchReplaceRule.ApplyTarget target;
                try {
                    target = MatchReplaceRule.ApplyTarget.valueOf(
                            rj.optString("target", "HEADERS_SIMPLE"));
                } catch (IllegalArgumentException e) {
                    target = MatchReplaceRule.ApplyTarget.HEADERS_SIMPLE;
                }
                user.addMatchReplaceRule(new MatchReplaceRule(
                        target,
                        rj.optString("matchPattern", ""),
                        rj.optString("replacePattern", ""),
                        rj.optBoolean("enabled", true),
                        rj.optBoolean("regexCaseSensitive", false)));
            }
        }

        return user;
    }

    private static String maskValue(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        if (value.length() <= 8) {
            return "****";
        }
        return value.substring(0, 2)
                + "…"
                + value.substring(value.length() - 2)
                + " (" + value.length() + ")";
    }

    private static String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    /** Table model for the users list. */
    private static class UsersTableModel extends AbstractTableModel {

        private static final long serialVersionUID = 1L;
        private final transient List<AuthCredentials> users = new ArrayList<>();
        private transient Runnable onEnabledChanged;

        @Override
        public int getRowCount() {
            return users.size();
        }

        @Override
        public int getColumnCount() {
            return 6;
        }

        @Override
        public String getColumnName(int column) {
            switch (column) {
                case 0:
                    return Constant.messages.getString("crimsonautorize.label.userName");
                case 1:
                    return Constant.messages.getString("crimsonautorize.users.column.enabled");
                case 2:
                    return Constant.messages.getString("crimsonautorize.users.column.headers");
                case 3:
                    return Constant.messages.getString("crimsonautorize.users.column.validation");
                case 4:
                    return Constant.messages.getString("crimsonautorize.users.column.rules");
                case 5:
                    return Constant.messages.getString("crimsonautorize.users.column.hosts");
                default:
                    return "";
            }
        }

        @Override
        public Class<?> getColumnClass(int columnIndex) {
            return columnIndex == 1 ? Boolean.class : String.class;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            AuthCredentials creds = users.get(rowIndex);
            if (creds == null) {
                return null;
            }

            switch (columnIndex) {
                case 0:
                    return creds.getUserName();
                case 1:
                    return creds.isEnabled();
                case 2:
                    return formatHeaders(creds);
                case 3:
                    if (!creds.isValidationEnabled()) {
                        return Constant.messages.getString("crimsonautorize.users.validation.off");
                    }
                    if (creds.getValidationUrl().trim().isEmpty()
                            || creds.getValidationMatchRegex().trim().isEmpty()) {
                        return Constant.messages.getString("crimsonautorize.users.validation.incomplete");
                    }
                    return Constant.messages.getString("crimsonautorize.users.validation.enabledState");
                case 4:
                    return Constant.messages.getString(
                            "crimsonautorize.users.rules.summary",
                            String.valueOf(creds.getDetectorRules().size()),
                            String.valueOf(creds.getMatchReplaceRules().size()));
                case 5:
                    return String.join(", ", creds.getAllowedHosts());
                default:
                    return null;
            }
        }

        @Override
        public boolean isCellEditable(int rowIndex, int columnIndex) {
            return columnIndex == 1;
        }

        public void setOnEnabledChanged(Runnable callback) {
            this.onEnabledChanged = callback;
        }

        @Override
        public void setValueAt(Object aValue, int rowIndex, int columnIndex) {
            if (columnIndex == 1 && aValue instanceof Boolean) {
                AuthCredentials creds = users.get(rowIndex);
                if (creds != null) {
                    creds.setEnabled((Boolean) aValue);
                    fireTableRowsUpdated(rowIndex, rowIndex);
                    if (onEnabledChanged != null) {
                        onEnabledChanged.run();
                    }
                }
            }
        }

        private String formatHeaders(AuthCredentials creds) {
            List<AuthCredentials.HeaderEntry> headers = creds.getHeaders();
            if (headers.isEmpty()) {
                return "";
            }
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < headers.size(); i++) {
                AuthCredentials.HeaderEntry header = headers.get(i);
                if (sb.length() > 0) {
                    sb.append("; ");
                }
                sb.append(header.getName()).append(": ").append(maskValue(header.getValue()));
            }
            return sb.toString();
        }

        public List<AuthCredentials> getUsers() {
            return new ArrayList<>(users);
        }

        public void setUsers(List<AuthCredentials> users) {
            this.users.clear();
            Map<String, AuthCredentials> uniqueUsers = new LinkedHashMap<>();
            if (users != null) {
                for (AuthCredentials user : users) {
                    String userName = user.getUserName();
                    if (userName != null && !uniqueUsers.containsKey(userName)) {
                        uniqueUsers.put(userName, user);
                    }
                }
            }
            this.users.addAll(uniqueUsers.values());
            fireTableDataChanged();
        }

        public boolean addUser(AuthCredentials user) {
            for (AuthCredentials existing : users) {
                if (existing.getUserName().equals(user.getUserName())) {
                    return false;
                }
            }
            users.add(user);
            fireTableRowsInserted(users.size() - 1, users.size() - 1);
            return true;
        }

        public void removeUser(int index) {
            if (index >= 0 && index < users.size()) {
                users.remove(index);
                fireTableRowsDeleted(index, index);
            }
        }

        public AuthCredentials getUserAt(int index) {
            if (index >= 0 && index < users.size()) {
                return users.get(index);
            }
            return null;
        }
    }

    /** Unified dialog for adding and editing a user. */
    private static class UserDialog extends JDialog {

        private static final long serialVersionUID = 1L;
        private transient AuthCredentials resultCredentials = null;
        private final JTextField userNameField;
        private final JTextField hostsField;
        private String initialHosts = "";
        private JTextArea rawHeadersArea;
        private DefaultTableModel headerTableModel;
        private JTable headerTable;
        private final JCheckBox enabledCheckBox;
        private JCheckBox validationEnabledCheckBox;
        private JTextField validationUrlField;
        private JTextField validationRegexField;
        private final JLabel validationTestLabel = new JLabel(" ");
        private final JLabel parseLabel = new JLabel(" ");
        private final DetectorRulesPanel detectorRulesPanel = new DetectorRulesPanel();
        private final MatchReplacePanel matchReplacePanel = new MatchReplacePanel();
        private final transient Set<String> reservedNames;
        private final String prefillRawHeaders;

        public UserDialog(
                Component parent,
                String title,
                AuthCredentials existing,
                Set<String> reservedNames,
                String prefillRawHeaders) {
            super(JOptionPane.getFrameForComponent(parent), title, true);
            this.reservedNames = reservedNames;
            this.prefillRawHeaders = prefillRawHeaders;
            setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
            setLayout(new BorderLayout(5, 5));

            JPanel content = new JPanel(new BorderLayout(5, 5));
            content.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

            JPanel namePanel = new JPanel(new GridBagLayout());
            namePanel.setBorder(BorderFactory.createTitledBorder(
                    Constant.messages.getString("crimsonautorize.label.userName")));
            GridBagConstraints ngbc = new GridBagConstraints();
            ngbc.insets = new Insets(4, 4, 4, 4);
            ngbc.fill = GridBagConstraints.HORIZONTAL;
            ngbc.weightx = 1.0;
            ngbc.gridx = 0;
            ngbc.gridy = 0;
            userNameField = new JTextField(existing != null ? existing.getUserName() : "", 25);
            namePanel.add(userNameField, ngbc);
            ngbc.gridx = 1;
            ngbc.weightx = 0.0;
            enabledCheckBox = new JCheckBox(
                    Constant.messages.getString("crimsonautorize.users.column.enabled"),
                    existing == null || existing.isEnabled());
            namePanel.add(enabledCheckBox, ngbc);
            // The hosts that can get these credentials.
            ngbc.gridx = 0;
            ngbc.gridy = 1;
            ngbc.gridwidth = 2;
            namePanel.add(new JLabel(
                    Constant.messages.getString("crimsonautorize.users.hosts.label")), ngbc);
            ngbc.gridy = 2;
            hostsField = new JTextField(25);
            hostsField.setToolTipText(
                    Constant.messages.getString("crimsonautorize.users.hosts.tooltip"));
            namePanel.add(hostsField, ngbc);
            setHosts(existing != null ? String.join(", ", existing.getAllowedHosts()) : null);
            content.add(namePanel, BorderLayout.NORTH);

            JTabbedPane tabs = new JTabbedPane();
            tabs.addTab(Constant.messages.getString("crimsonautorize.users.dialog.headersTab"),
                    createHeadersTab());
            tabs.addTab(Constant.messages.getString("crimsonautorize.users.validation.title"),
                    createValidationTab(existing));
            tabs.addTab(Constant.messages.getString("crimsonautorize.tab.detectors"),
                    createDetectorTab(existing));
            tabs.addTab(Constant.messages.getString("crimsonautorize.matchreplace.title"),
                    createMatchReplaceTab(existing));
            content.add(tabs, BorderLayout.CENTER);
            if (prefillRawHeaders != null && !prefillRawHeaders.trim().isEmpty()) {
                rawHeadersArea.setText(prefillRawHeaders);
                parseRawHeaders();
            }

            add(content, BorderLayout.CENTER);

            JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 5));
            JButton okButton = new JButton(Constant.messages.getString("crimsonautorize.dialog.ok"));
            JButton cancelButton = new JButton(Constant.messages.getString("crimsonautorize.dialog.cancel"));
            okButton.addActionListener(e -> onOk());
            cancelButton.addActionListener(e -> dispose());
            buttonPanel.add(okButton);
            buttonPanel.add(cancelButton);
            add(buttonPanel, BorderLayout.SOUTH);

            getRootPane().setDefaultButton(okButton);
            setPreferredSize(new Dimension(720, 560));
            pack();
            setSize(Math.max(700, getWidth()), Math.max(540, getHeight()));
            setLocationRelativeTo(parent);
        }

        void setHosts(String hosts) {
            initialHosts = hosts != null ? hosts : "";
            hostsField.setText(initialHosts);
        }

        boolean hostsChanged() {
            return !initialHosts.equals(hostsField.getText());
        }

        private JPanel createHeadersTab() {
            JPanel panel = new JPanel(new BorderLayout(5, 5));

            JPanel rawPanel = new JPanel(new BorderLayout(5, 5));
            rawPanel.setBorder(BorderFactory.createTitledBorder(
                    Constant.messages.getString("crimsonautorize.label.pasteHeaders")));
            rawHeadersArea = new JTextArea(5, 40);
            rawHeadersArea.setLineWrap(true);
            rawHeadersArea.setWrapStyleWord(true);
            rawHeadersArea.setToolTipText(
                    Constant.messages.getString("crimsonautorize.users.headers.placeholder"));
            rawPanel.add(new JScrollPane(rawHeadersArea), BorderLayout.CENTER);

            JPanel rawButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
            JButton parseButton = new JButton(
                    Constant.messages.getString("crimsonautorize.dialog.addUser.parseHeaders"));
            parseButton.setToolTipText(Constant.messages.getString("crimsonautorize.tooltip.parseHeaders"));
            parseButton.addActionListener(e -> parseRawHeaders());
            JButton pasteButton = new JButton(
                    Constant.messages.getString("crimsonautorize.users.dialog.pasteClipboard"));
            pasteButton.addActionListener(e -> {
                try {
                    java.awt.datatransfer.Clipboard clipboard =
                            java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
                    Object data = clipboard.getData(java.awt.datatransfer.DataFlavor.stringFlavor);
                    if (data != null) {
                        rawHeadersArea.setText(String.valueOf(data));
                    }
                } catch (Exception ignored) {
                    // Clipboard unavailable
                }
            });
            rawButtons.add(parseButton);
            rawButtons.add(pasteButton);
            rawButtons.add(parseLabel);
            rawPanel.add(rawButtons, BorderLayout.SOUTH);
            panel.add(rawPanel, BorderLayout.NORTH);

            JPanel tablePanel = new JPanel(new BorderLayout(5, 5));
            tablePanel.setBorder(BorderFactory.createTitledBorder(
                    Constant.messages.getString("crimsonautorize.label.parsedHeaders")));
            headerTableModel = new DefaultTableModel(
                    new Object[] {
                        Constant.messages.getString("crimsonautorize.label.headerName"),
                        Constant.messages.getString("crimsonautorize.label.headerValue")
                    },
                    0);
            headerTable = new JTable(headerTableModel);
            tablePanel.add(new JScrollPane(headerTable), BorderLayout.CENTER);

            JPanel tableButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
            JButton addHeaderButton = new JButton(
                    Constant.messages.getString("crimsonautorize.users.header.addHeader"));
            JButton removeHeaderButton = new JButton(
                    Constant.messages.getString("crimsonautorize.users.header.removeHeader"));
            addHeaderButton.addActionListener(e -> headerTableModel.addRow(new Object[] {"", ""}));
            removeHeaderButton.addActionListener(e -> {
                int row = headerTable.getSelectedRow();
                if (row >= 0) {
                    headerTableModel.removeRow(row);
                }
            });
            tableButtons.add(addHeaderButton);
            tableButtons.add(removeHeaderButton);
            tablePanel.add(tableButtons, BorderLayout.SOUTH);
            panel.add(tablePanel, BorderLayout.CENTER);

            return panel;
        }

        private JPanel createValidationTab(AuthCredentials existing) {
            JPanel panel = new JPanel(new GridBagLayout());
            GridBagConstraints gbc = new GridBagConstraints();
            gbc.insets = new Insets(4, 4, 4, 4);
            gbc.anchor = GridBagConstraints.WEST;
            gbc.fill = GridBagConstraints.HORIZONTAL;
            gbc.gridx = 0;
            gbc.gridy = 0;
            gbc.gridwidth = 2;
            validationEnabledCheckBox = new JCheckBox(
                    Constant.messages.getString("crimsonautorize.users.validation.enabled"),
                    existing != null && existing.isValidationEnabled());
            validationEnabledCheckBox.setToolTipText(
                    Constant.messages.getString("crimsonautorize.users.validation.tooltip"));
            panel.add(validationEnabledCheckBox, gbc);

            gbc.gridy = 1;
            gbc.gridwidth = 1;
            gbc.weightx = 0;
            panel.add(new JLabel(Constant.messages.getString("crimsonautorize.users.validation.url")), gbc);
            gbc.gridx = 1;
            gbc.weightx = 1;
            validationUrlField = new JTextField(existing != null ? existing.getValidationUrl() : "", 30);
            validationUrlField.setToolTipText(
                    Constant.messages.getString("crimsonautorize.users.validation.tooltip"));
            panel.add(validationUrlField, gbc);

            gbc.gridy = 2;
            gbc.gridx = 0;
            gbc.weightx = 0;
            panel.add(new JLabel(Constant.messages.getString("crimsonautorize.users.validation.regex")), gbc);
            gbc.gridx = 1;
            gbc.weightx = 1;
            validationRegexField = new JTextField(
                    existing != null ? existing.getValidationMatchRegex() : "", 30);
            validationRegexField.setToolTipText(
                    Constant.messages.getString("crimsonautorize.users.validation.tooltip"));
            panel.add(validationRegexField, gbc);

            gbc.gridy = 3;
            gbc.gridx = 0;
            gbc.gridwidth = 2;
            JPanel testPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
            JButton testButton = new JButton(
                    Constant.messages.getString("crimsonautorize.users.validation.test"));
            testButton.addActionListener(e -> testValidation());
            testPanel.add(testButton);
            testPanel.add(validationTestLabel);
            panel.add(testPanel, gbc);

            gbc.gridy = 4;
            gbc.weighty = 1;
            gbc.fill = GridBagConstraints.BOTH;
            panel.add(new JPanel(), gbc);
            return panel;
        }

        private JPanel createDetectorTab(AuthCredentials existing) {
            JPanel panel = new JPanel(new BorderLayout(5, 5));
            panel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
            detectorRulesPanel.setRules(existing != null ? existing.getDetectorRules() : new ArrayList<>());
            panel.add(detectorRulesPanel, BorderLayout.CENTER);
            return panel;
        }

        private JPanel createMatchReplaceTab(AuthCredentials existing) {
            JPanel panel = new JPanel(new BorderLayout(5, 5));
            panel.setBorder(BorderFactory.createEmptyBorder(5, 5, 5, 5));
            matchReplacePanel.setRules(
                    existing != null ? existing.getMatchReplaceRules() : new ArrayList<>());
            panel.add(matchReplacePanel, BorderLayout.CENTER);
            return panel;
        }

        private void testValidation() {
            AuthCredentials temp = buildCredentials(true);
            if (temp == null) {
                return;
            }
            temp.setValidationEnabled(validationEnabledCheckBox.isSelected());
            temp.setValidationUrl(validationUrlField.getText() == null ? "" : validationUrlField.getText());
            temp.setValidationMatchRegex(validationRegexField.getText() == null
                    ? ""
                    : validationRegexField.getText());
            if (!temp.isValidationEnabled()) {
                validationTestLabel.setText(Constant.messages.getString(
                        "crimsonautorize.users.validation.notEnabled"));
                return;
            }
            validationTestLabel.setText(Constant.messages.getString(
                    "crimsonautorize.users.validation.testing"));
            new SwingWorker<SessionValidator.ValidationStatus, Void>() {
                @Override
                protected SessionValidator.ValidationStatus doInBackground() {
                    return SessionValidator.validateNow(temp);
                }

                @Override
                protected void done() {
                    try {
                        SessionValidator.ValidationStatus status = get();
                        switch (status) {
                            case VALID:
                                validationTestLabel.setText(Constant.messages.getString(
                                        "crimsonautorize.users.validation.valid"));
                                break;
                            case INVALID:
                                validationTestLabel.setText(Constant.messages.getString(
                                        "crimsonautorize.users.validation.invalid"));
                                break;
                            case BLOCKED:
                                validationTestLabel.setText(Constant.messages.getString(
                                        "crimsonautorize.users.validation.blocked"));
                                break;
                            case NOT_CONFIGURED:
                                validationTestLabel.setText(Constant.messages.getString(
                                        "crimsonautorize.users.validation.notConfigured"));
                                break;
                            case ERROR:
                            default:
                                validationTestLabel.setText(Constant.messages.getString(
                                        "crimsonautorize.users.validation.error"));
                                break;
                        }
                    } catch (Exception ex) {
                        validationTestLabel.setText(Constant.messages.getString(
                                "crimsonautorize.users.validation.errorShort"));
                    }
                }
            }.execute();
        }

        private void parseRawHeaders() {
            String rawText = rawHeadersArea.getText();
            if (rawText == null || rawText.trim().isEmpty()) {
                return;
            }
            int parsed = 0;
            int skipped = 0;
            String[] lines = rawText.split("\\r?\\n");
            String lastName = null;
            for (String line : lines) {
                if (line.trim().isEmpty()) {
                    continue;
                }
                // Skip HTTP request start line if a full raw request was pasted
                if (line.matches("^[A-Z]+\\s+\\S+\\s+HTTP/\\d\\.\\d.*$")) {
                    continue;
                }
                // Folded continuation line
                if ((line.startsWith(" ") || line.startsWith("\t")) && lastName != null) {
                    for (int i = 0; i < headerTableModel.getRowCount(); i++) {
                        if (String.valueOf(headerTableModel.getValueAt(i, 0)).equalsIgnoreCase(lastName)) {
                            String existing = String.valueOf(headerTableModel.getValueAt(i, 1));
                            headerTableModel.setValueAt(existing + " " + line.trim(), i, 1);
                            break;
                        }
                    }
                    continue;
                }
                int colonIdx = line.indexOf(':');
                if (colonIdx <= 0) {
                    skipped++;
                    continue;
                }
                String name = line.substring(0, colonIdx).trim();
                String value = line.substring(colonIdx + 1).trim();
                if (!AuthCredentials.isValidHeaderName(name)) {
                    skipped++;
                    continue;
                }
                lastName = name;
                boolean found = false;
                for (int i = 0; i < headerTableModel.getRowCount(); i++) {
                    String existingName = (String) headerTableModel.getValueAt(i, 0);
                    if (existingName != null && existingName.equalsIgnoreCase(name)) {
                        headerTableModel.setValueAt(value, i, 1);
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    headerTableModel.addRow(new Object[] {name, value});
                }
                parsed++;
            }
            parseLabel.setText(Constant.messages.getString(
                    "crimsonautorize.users.parsed",
                    String.valueOf(parsed),
                    skipped > 0
                            ? Constant.messages.getString(
                                    "crimsonautorize.users.skippedLines", String.valueOf(skipped))
                            : ""));
        }

        private AuthCredentials buildCredentials(boolean forValidationTest) {
            String userName = userNameField.getText().trim();
            if (userName.isEmpty()) {
                JOptionPane.showMessageDialog(
                        UserDialog.this,
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.missingName"),
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.validation"),
                        JOptionPane.ERROR_MESSAGE);
                return null;
            }

            List<AuthCredentials.HeaderEntry> headers = new ArrayList<>();
            for (int i = 0; i < headerTableModel.getRowCount(); i++) {
                String name = (String) headerTableModel.getValueAt(i, 0);
                String value = (String) headerTableModel.getValueAt(i, 1);
                if (name == null || name.trim().isEmpty()) {
                    continue;
                }
                name = name.trim();
                if (!AuthCredentials.isValidHeaderName(name)) {
                    JOptionPane.showMessageDialog(
                            UserDialog.this,
                            Constant.messages.getString("crimsonautorize.users.invalidHeaderName", name),
                            Constant.messages.getString("crimsonautorize.dialog.addUser.error.validation"),
                            JOptionPane.ERROR_MESSAGE);
                    return null;
                }
                headers.add(new AuthCredentials.HeaderEntry(name, value != null ? value : ""));
            }

            if (validationEnabledCheckBox.isSelected() && !forValidationTest) {
                String url = validationUrlField.getText().trim();
                String regex = validationRegexField.getText().trim();
                if (url.isEmpty() || regex.isEmpty()) {
                    JOptionPane.showMessageDialog(
                            UserDialog.this,
                            Constant.messages.getString("crimsonautorize.users.validation.required"),
                            Constant.messages.getString("crimsonautorize.dialog.addUser.error.validation"),
                            JOptionPane.ERROR_MESSAGE);
                    return null;
                }
                try {
                    Pattern.compile(regex);
                } catch (Exception e) {
                    JOptionPane.showMessageDialog(
                            UserDialog.this,
                            Constant.messages.getString("crimsonautorize.error.invalidRegex", regex),
                            Constant.messages.getString("crimsonautorize.dialog.addUser.error.validation"),
                            JOptionPane.ERROR_MESSAGE);
                    return null;
                }
            }

            AuthCredentials creds = new AuthCredentials(userName);
            creds.setEnabled(enabledCheckBox.isSelected());
            creds.setValidationEnabled(validationEnabledCheckBox.isSelected());
            creds.setValidationUrl(validationUrlField.getText());
            creds.setValidationMatchRegex(validationRegexField.getText());
            creds.setHeaders(headers);
            creds.setAllowedHosts(hostsField.getText());
            creds.setDetectorRules(detectorRulesPanel.getRules());
            creds.setMatchReplaceRules(matchReplacePanel.getRules());
            return creds;
        }

        private void onOk() {
            String userName = userNameField.getText().trim();
            if (!userName.isEmpty() && reservedNames != null && reservedNames.contains(userName)) {
                JOptionPane.showMessageDialog(
                        UserDialog.this,
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.duplicateUser"),
                        Constant.messages.getString("crimsonautorize.dialog.addUser.error.validation"),
                        JOptionPane.ERROR_MESSAGE);
                return;
            }
            AuthCredentials creds = buildCredentials(false);
            if (creds != null) {
                resultCredentials = creds;
                dispose();
            }
        }

        public AuthCredentials getCredentials() {
            return resultCredentials;
        }
    }

    /** Cell renderer for the headers column that shows a masked tooltip with all headers. */
    private static class HeadersCellRenderer extends javax.swing.table.DefaultTableCellRenderer {

        private static final long serialVersionUID = 1L;

        @Override
        public Component getTableCellRendererComponent(
                JTable table,
                Object value,
                boolean isSelected,
                boolean hasFocus,
                int row,
                int column) {

            Component c = super.getTableCellRendererComponent(
                    table, value, isSelected, hasFocus, row, column);

            if (c instanceof JLabel) {
                JLabel label = (JLabel) c;
                int modelRow = table.convertRowIndexToModel(row);
                if (table.getModel() instanceof UsersTableModel) {
                    UsersTableModel model = (UsersTableModel) table.getModel();
                    AuthCredentials creds = model.getUserAt(modelRow);
                    if (creds != null && !creds.getHeaders().isEmpty()) {
                        StringBuilder tooltip = new StringBuilder("<html>");
                        for (AuthCredentials.HeaderEntry header : creds.getHeaders()) {
                            if (tooltip.length() > 6) {
                                tooltip.append("<br>");
                            }
                            tooltip.append("<b>")
                                    .append(escapeHtml(header.getName()))
                                    .append(":</b> ")
                                    .append(escapeHtml(maskValue(header.getValue())));
                        }
                        tooltip.append("</html>");
                        label.setToolTipText(tooltip.toString());
                    } else {
                        label.setToolTipText(null);
                    }
                }
            }
            return c;
        }
    }
}
