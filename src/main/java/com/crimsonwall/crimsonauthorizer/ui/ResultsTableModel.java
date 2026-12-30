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

import java.text.MessageFormat;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.table.AbstractTableModel;
import org.parosproxy.paros.Constant;
import com.crimsonwall.crimsonauthorizer.AuthCredentials;
import com.crimsonwall.crimsonauthorizer.AuthorizationResult;
import com.crimsonwall.crimsonauthorizer.EndpointUtils;
import com.crimsonwall.crimsonauthorizer.EnforcementStatus;

/** Table model for displaying authorization test results with dynamic columns per user. */
public class ResultsTableModel extends AbstractTableModel {

    private static final long serialVersionUID = 1L;

    private final transient List<AuthorizationResult> allResults = new ArrayList<>();
    private final transient List<AuthorizationResult> displayResults = new ArrayList<>();
    private final transient Map<AuthorizationResult, Integer> hitCounts = new IdentityHashMap<>();
    private transient List<AuthCredentials> users = new ArrayList<>();
    private boolean testUnauthenticated = true;
    private boolean groupByEndpoint = false;
    private int maxResults = 10000;
    private final transient SimpleDateFormat timeFormat = new SimpleDateFormat("HH:mm:ss");

    private int bypassedCount;
    private int enforcedCount;
    private int undeterminedCount;
    private int skippedCount;
    private int disabledCount;
    private int invalidSessionCount;

    /** Fixed column indices. */
    private static final int COL_ID = 0;
    private static final int COL_TIME = 1;
    private static final int COL_METHOD = 2;
    private static final int COL_URL = 3;
    private static final int COL_ORIG_STATUS = 4;
    private static final int COL_ORIG_LEN = 5;
    private static final int COL_HITS = 6;
    private static final int COL_VERDICT = 7;
    private static final int COL_NOTES = 8;
    private static final int FIXED_COL_COUNT = 9;

    public void setUsers(List<AuthCredentials> users) {
        Map<String, AuthCredentials> uniqueUsers = new LinkedHashMap<>();
        if (users != null) {
            for (AuthCredentials user : users) {
                String userName = user.getUserName();
                if (userName != null && !uniqueUsers.containsKey(userName)) {
                    uniqueUsers.put(userName, user);
                }
            }
        }
        this.users = new ArrayList<>(uniqueUsers.values());
        fireTableStructureChanged();
    }

    public void setTestUnauthenticated(boolean testUnauthenticated) {
        if (this.testUnauthenticated != testUnauthenticated) {
            this.testUnauthenticated = testUnauthenticated;
            fireTableStructureChanged();
        }
    }

    public void setGroupByEndpoint(boolean group) {
        if (this.groupByEndpoint != group) {
            this.groupByEndpoint = group;
            rebuildDisplay();
            fireTableDataChanged();
        }
    }

    public boolean isGroupByEndpoint() {
        return groupByEndpoint;
    }

    public void setMaxResults(int maxResults) {
        this.maxResults = Math.max(1, maxResults);
        boolean changed = false;
        while (allResults.size() > this.maxResults) {
            AuthorizationResult removed = allResults.remove(0);
            decrementCount(removed.getWorstStatus());
            changed = true;
        }
        if (changed) {
            rebuildDisplay();
            fireTableDataChanged();
        }
    }

    @Override
    public int getColumnCount() {
        int count = FIXED_COL_COUNT;
        count += users.size() * 2;
        if (testUnauthenticated) {
            count += 2;
        }
        return count;
    }

    @Override
    public String getColumnName(int column) {
        if (column < FIXED_COL_COUNT) {
            switch (column) {
                case COL_ID:
                    return Constant.messages.getString("crimsonautorize.table.id");
                case COL_TIME:
                    return Constant.messages.getString("crimsonautorize.table.time");
                case COL_METHOD:
                    return Constant.messages.getString("crimsonautorize.table.method");
                case COL_URL:
                    return Constant.messages.getString("crimsonautorize.table.url");
                case COL_ORIG_STATUS:
                    return Constant.messages.getString("crimsonautorize.table.origStatus");
                case COL_ORIG_LEN:
                    return Constant.messages.getString("crimsonautorize.table.origlen");
                case COL_HITS:
                    return Constant.messages.getString("crimsonautorize.table.hits");
                case COL_VERDICT:
                    return Constant.messages.getString("crimsonautorize.table.verdict");
                case COL_NOTES:
                    return Constant.messages.getString("crimsonautorize.table.notes");
                default:
                    break;
            }
        }

        int dynamicCol = column - FIXED_COL_COUNT;
        int userCols = users.size() * 2;

        if (dynamicCol < userCols) {
            int userIndex = dynamicCol / 2;
            boolean isStatus = dynamicCol % 2 == 1;
            String userName = users.get(userIndex).getUserName();
            String pattern = isStatus
                    ? Constant.messages.getString("crimsonautorize.table.userStatus")
                    : Constant.messages.getString("crimsonautorize.table.userLen");
            return MessageFormat.format(pattern, userName);
        }

        int unauthCol = dynamicCol - userCols;
        boolean isStatus = unauthCol % 2 == 1;
        return isStatus
                ? Constant.messages.getString("crimsonautorize.table.unauthStatus")
                : Constant.messages.getString("crimsonautorize.table.unauthLen");
    }

    @Override
    public int getRowCount() {
        return displayResults.size();
    }

    @Override
    public Class<?> getColumnClass(int columnIndex) {
        if (columnIndex == COL_ID
                || columnIndex == COL_ORIG_LEN
                || columnIndex == COL_ORIG_STATUS
                || columnIndex == COL_HITS) {
            return Integer.class;
        }
        return String.class;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        if (rowIndex < 0 || rowIndex >= displayResults.size()) {
            return "";
        }
        AuthorizationResult result = displayResults.get(rowIndex);

        if (columnIndex < FIXED_COL_COUNT) {
            switch (columnIndex) {
                case COL_ID:
                    return result.getId();
                case COL_TIME:
                    return timeFormat.format(new Date(result.getTimestamp()));
                case COL_METHOD:
                    return result.getMethod();
                case COL_URL:
                    return result.getUrl();
                case COL_ORIG_STATUS:
                    return result.getOriginalStatusCode();
                case COL_ORIG_LEN:
                    return result.getOriginalResponseLength();
                case COL_HITS:
                    return hitCounts.getOrDefault(result, 1);
                case COL_VERDICT:
                    return result.getManualVerdict().getDisplayText();
                case COL_NOTES:
                    return result.getNotes();
                default:
                    break;
            }
        }

        int dynamicCol = columnIndex - FIXED_COL_COUNT;
        int userCols = users.size() * 2;

        if (dynamicCol < userCols) {
            int userIndex = dynamicCol / 2;
            boolean isStatus = dynamicCol % 2 == 1;
            AuthCredentials user = users.get(userIndex);
            String userName = user.getUserName();
            Map<String, AuthorizationResult.UserTestResult> userResults = result.getUserResults();
            AuthorizationResult.UserTestResult userResult = userResults.get(userName);

            if (userResult == null) {
                return isStatus ? EnforcementStatus.DISABLED.getDisplayText() : 0;
            }

            if (isStatus) {
                return userResult.getStatus().getDisplayText();
            }
            return userResult.getResponseLength();
        }

        int unauthCol = dynamicCol - userCols;
        boolean isStatus = unauthCol % 2 == 1;

        if (isStatus) {
            return result.getUnauthenticatedStatus() != null
                    ? result.getUnauthenticatedStatus().getDisplayText()
                    : "";
        }
        if (result.getUnauthenticatedMessage() != null
                && result.getUnauthenticatedMessage().getResponseBody() != null) {
            return result.getUnauthenticatedMessage().getResponseBody().length();
        }
        return 0;
    }

    /** Gets the enforcement status for a specific column, used by the cell renderer. */
    public EnforcementStatus getStatusAt(int rowIndex, int columnIndex) {
        if (rowIndex < 0 || rowIndex >= displayResults.size()) {
            return null;
        }
        AuthorizationResult result = displayResults.get(rowIndex);

        if (columnIndex < FIXED_COL_COUNT) {
            return null;
        }

        int dynamicCol = columnIndex - FIXED_COL_COUNT;
        int userCols = users.size() * 2;

        if (dynamicCol < userCols) {
            boolean isStatus = dynamicCol % 2 == 1;
            if (!isStatus) {
                return null;
            }

            int userIndex = dynamicCol / 2;
            AuthCredentials user = users.get(userIndex);
            AuthorizationResult.UserTestResult userResult =
                    result.getUserResults().get(user.getUserName());
            return userResult != null ? userResult.getStatus() : EnforcementStatus.DISABLED;
        }

        int unauthCol = dynamicCol - userCols;
        boolean isStatus = unauthCol % 2 == 1;
        if (!isStatus) {
            return null;
        }

        return result.getUnauthenticatedStatus() != null
                ? result.getUnauthenticatedStatus()
                : EnforcementStatus.DISABLED;
    }

    public void addResult(AuthorizationResult result) {
        int trimmed = 0;
        while (allResults.size() >= maxResults && !allResults.isEmpty()) {
            AuthorizationResult removed = allResults.remove(0);
            decrementCount(removed.getWorstStatus());
            trimmed++;
        }
        incrementCount(result.getWorstStatus());
        allResults.add(result);
        if (groupByEndpoint) {
            rebuildDisplay();
            fireTableDataChanged();
            return;
        }
        // Report only the changed rows. A full reload would clear the selection.
        trimmed = Math.min(trimmed, displayResults.size());
        if (trimmed > 0) {
            for (int i = 0; i < trimmed; i++) {
                hitCounts.remove(displayResults.remove(0));
            }
            fireTableRowsDeleted(0, trimmed - 1);
        }
        displayResults.add(result);
        hitCounts.put(result, 1);
        fireTableRowsInserted(displayResults.size() - 1, displayResults.size() - 1);
    }

    public void replaceAllResults(List<AuthorizationResult> results) {
        allResults.clear();
        bypassedCount = 0;
        enforcedCount = 0;
        undeterminedCount = 0;
        skippedCount = 0;
        disabledCount = 0;
        invalidSessionCount = 0;
        if (results != null) {
            for (AuthorizationResult result : results) {
                if (result != null) {
                    allResults.add(result);
                    incrementCount(result.getWorstStatus());
                }
            }
        }
        while (allResults.size() > maxResults) {
            AuthorizationResult removed = allResults.remove(0);
            decrementCount(removed.getWorstStatus());
        }
        rebuildDisplay();
        fireTableDataChanged();
    }

    /**
     * Updates an existing result in place with new test data.
     *
     * @param updatedResult The result with updated test data.
     * @return true if the result was found and updated, false otherwise.
     */
    public boolean updateResult(AuthorizationResult updatedResult) {
        for (int i = 0; i < allResults.size(); i++) {
            if (allResults.get(i).getId() == updatedResult.getId()) {
                decrementCount(allResults.get(i).getWorstStatus());
                incrementCount(updatedResult.getWorstStatus());
                allResults.set(i, updatedResult);
                rebuildDisplay();
                fireTableDataChanged();
                return true;
            }
        }
        return false;
    }

    /** Refreshes the model row for an in-place metadata edit (verdict/notes). */
    public void refreshResultMetadata(AuthorizationResult result) {
        rebuildDisplay();
        fireTableDataChanged();
    }

    private void rebuildDisplay() {
        displayResults.clear();
        hitCounts.clear();
        if (!groupByEndpoint) {
            displayResults.addAll(allResults);
            for (AuthorizationResult result : displayResults) {
                hitCounts.put(result, 1);
            }
            return;
        }
        Map<String, AuthorizationResult> representatives = new LinkedHashMap<>();
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (AuthorizationResult result : allResults) {
            String key = EndpointUtils.endpointKey(result.getMethod(), result.getUrl());
            Integer count = counts.get(key);
            if (count == null) {
                representatives.put(key, result);
                counts.put(key, 1);
            } else {
                // Keep the most recent result as the representative row
                representatives.put(key, result);
                counts.put(key, count + 1);
            }
        }
        for (Map.Entry<String, AuthorizationResult> entry : representatives.entrySet()) {
            AuthorizationResult representative = entry.getValue();
            displayResults.add(representative);
            hitCounts.put(representative, counts.get(entry.getKey()));
        }
    }

    private void incrementCount(EnforcementStatus status) {
        if (status == null) {
            return;
        }
        switch (status) {
            case BYPASSED: bypassedCount++; break;
            case ENFORCED: enforcedCount++; break;
            case UNDETERMINED: undeterminedCount++; break;
            case SKIPPED: skippedCount++; break;
            case DISABLED: disabledCount++; break;
            case INVALID_SESSION: invalidSessionCount++; break;
            default: break;
        }
    }

    private void decrementCount(EnforcementStatus status) {
        if (status == null) {
            return;
        }
        switch (status) {
            case BYPASSED: if (bypassedCount > 0) bypassedCount--; break;
            case ENFORCED: if (enforcedCount > 0) enforcedCount--; break;
            case UNDETERMINED: if (undeterminedCount > 0) undeterminedCount--; break;
            case SKIPPED: if (skippedCount > 0) skippedCount--; break;
            case DISABLED: if (disabledCount > 0) disabledCount--; break;
            case INVALID_SESSION: if (invalidSessionCount > 0) invalidSessionCount--; break;
            default: break;
        }
    }

    public int getBypassedCount() { return bypassedCount; }
    public int getEnforcedCount() { return enforcedCount; }
    public int getUndeterminedCount() { return undeterminedCount; }
    public int getSkippedCount() { return skippedCount; }
    public int getDisabledCount() { return disabledCount; }
    public int getInvalidSessionCount() { return invalidSessionCount; }

    public void clearResults() {
        allResults.clear();
        displayResults.clear();
        hitCounts.clear();
        bypassedCount = 0;
        enforcedCount = 0;
        undeterminedCount = 0;
        skippedCount = 0;
        disabledCount = 0;
        invalidSessionCount = 0;
        fireTableDataChanged();
    }

    public AuthorizationResult getResultAt(int row) {
        if (row >= 0 && row < displayResults.size()) {
            return displayResults.get(row);
        }
        return null;
    }

    public List<AuthorizationResult> getAllResults() {
        return new ArrayList<>(allResults);
    }

    public int getTotalCount() {
        return allResults.size();
    }

    /**
     * Returns the user name if {@code columnIndex} belongs to a named user's columns, or
     * {@code null} for fixed columns and the unauthenticated columns.
     */
    public String getUserNameForColumn(int columnIndex) {
        if (columnIndex < FIXED_COL_COUNT) {
            return null;
        }
        int dynamicCol = columnIndex - FIXED_COL_COUNT;
        int userCols = users.size() * 2;
        if (dynamicCol < userCols) {
            return users.get(dynamicCol / 2).getUserName();
        }
        return null;
    }
}
