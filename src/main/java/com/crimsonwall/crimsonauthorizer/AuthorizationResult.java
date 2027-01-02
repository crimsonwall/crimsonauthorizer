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
package com.crimsonwall.crimsonauthorizer;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.parosproxy.paros.network.HttpMessage;

/** Data model holding the result of authorization testing for a single intercepted request. */
public class AuthorizationResult {

    /** Manual review verdict assigned by the tester. */
    public enum ReviewVerdict {
        NONE(""),
        CONFIRMED("Confirmed"),
        FALSE_POSITIVE("False Positive"),
        NEEDS_REVIEW("Needs Review");

        private final String displayText;

        ReviewVerdict(String displayText) {
            this.displayText = displayText;
        }

        public String getDisplayText() {
            return displayText;
        }

        @Override
        public String toString() {
            return displayText;
        }
    }

    private int id;
    private final String method;
    private final String url;
    private final HttpMessage originalMessage;
    private final int originalResponseLength;
    private final int originalStatusCode;
    private long timestamp;
    private volatile ReviewVerdict manualVerdict = ReviewVerdict.NONE;
    private volatile String notes = "";

    private HttpMessage unauthenticatedMessage;
    private EnforcementStatus unauthenticatedStatus;
    private DetectionOutcome.Confidence unauthenticatedConfidence = DetectionOutcome.Confidence.UNKNOWN;
    private String unauthenticatedReasons = "";

    private final Map<String, UserTestResult> userResults;

    /** Result for a single user test. */
    public static class UserTestResult {
        private String userName;
        private final HttpMessage modifiedMessage;
        private volatile EnforcementStatus status;
        private final int responseLength;
        private final int statusCode;
        private DetectionOutcome.Confidence confidence = DetectionOutcome.Confidence.UNKNOWN;
        private String reasonCodes = "";

        public UserTestResult(String userName, HttpMessage modifiedMessage, EnforcementStatus status) {
            this(userName, modifiedMessage, status, responseLength(modifiedMessage), statusCode(modifiedMessage));
        }

        public UserTestResult(
                String userName,
                HttpMessage modifiedMessage,
                EnforcementStatus status,
                int responseLength,
                int statusCode) {
            this.userName = userName;
            this.modifiedMessage = modifiedMessage;
            this.status = status;
            this.responseLength = responseLength;
            this.statusCode = statusCode;
        }

        private static int responseLength(HttpMessage msg) {
            if (msg == null || msg.getResponseBody() == null) {
                return 0;
            }
            return msg.getResponseBody().length();
        }

        private static int statusCode(HttpMessage msg) {
            if (msg == null || msg.getResponseHeader() == null) {
                return 0;
            }
            return msg.getResponseHeader().getStatusCode();
        }

        public String getUserName() {
            return userName;
        }

        public void setUserName(String userName) {
            this.userName = userName;
        }

        public HttpMessage getModifiedMessage() {
            return modifiedMessage;
        }

        public EnforcementStatus getStatus() {
            return status;
        }

        /** Changes the verdict, for example when the access matrix permits the access. */
        public void setStatus(EnforcementStatus status) {
            this.status = status;
        }

        public int getResponseLength() {
            return responseLength;
        }

        public int getStatusCode() {
            return statusCode;
        }

        public DetectionOutcome.Confidence getConfidence() {
            return confidence;
        }

        public void setConfidence(DetectionOutcome.Confidence confidence) {
            this.confidence = confidence != null ? confidence : DetectionOutcome.Confidence.UNKNOWN;
        }

        public String getReasonCodes() {
            return reasonCodes;
        }

        public void setReasonCodes(String reasonCodes) {
            this.reasonCodes = reasonCodes != null ? reasonCodes : "";
        }
    }

    public AuthorizationResult(
            int id, String method, String url, HttpMessage originalMessage, int originalResponseLength) {
        this.id = id;
        this.method = method;
        this.url = url;
        this.originalMessage = originalMessage;
        this.originalResponseLength = originalResponseLength;
        this.originalStatusCode =
                originalMessage != null && originalMessage.getResponseHeader() != null
                        ? originalMessage.getResponseHeader().getStatusCode()
                        : 0;
        this.timestamp = System.currentTimeMillis();
        this.userResults = new LinkedHashMap<>();
    }

    public int getId() {
        return id;
    }

    public void setId(int id) {
        this.id = id;
    }

    public String getMethod() {
        return method;
    }

    public String getUrl() {
        return url;
    }

    public HttpMessage getOriginalMessage() {
        return originalMessage;
    }

    public int getOriginalResponseLength() {
        return originalResponseLength;
    }

    public int getOriginalStatusCode() {
        return originalStatusCode;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(long timestamp) {
        this.timestamp = timestamp;
    }

    public ReviewVerdict getManualVerdict() {
        return manualVerdict;
    }

    public void setManualVerdict(ReviewVerdict manualVerdict) {
        this.manualVerdict = manualVerdict != null ? manualVerdict : ReviewVerdict.NONE;
    }

    public String getNotes() {
        return notes;
    }

    public void setNotes(String notes) {
        this.notes = notes != null ? notes : "";
    }

    /** Normalised endpoint template (method + path with dynamic IDs collapsed). */
    public String getEndpointKey() {
        return EndpointUtils.endpointKey(method, url);
    }

    public HttpMessage getUnauthenticatedMessage() {
        return unauthenticatedMessage;
    }

    public void setUnauthenticatedMessage(HttpMessage unauthenticatedMessage) {
        this.unauthenticatedMessage = unauthenticatedMessage;
    }

    public EnforcementStatus getUnauthenticatedStatus() {
        return unauthenticatedStatus;
    }

    public void setUnauthenticatedStatus(EnforcementStatus unauthenticatedStatus) {
        this.unauthenticatedStatus = unauthenticatedStatus;
    }

    public DetectionOutcome.Confidence getUnauthenticatedConfidence() {
        return unauthenticatedConfidence;
    }

    public void setUnauthenticatedConfidence(DetectionOutcome.Confidence confidence) {
        this.unauthenticatedConfidence =
                confidence != null ? confidence : DetectionOutcome.Confidence.UNKNOWN;
    }

    public String getUnauthenticatedReasons() {
        return unauthenticatedReasons;
    }

    public void setUnauthenticatedReasons(String reasons) {
        this.unauthenticatedReasons = reasons != null ? reasons : "";
    }

    public synchronized void addUserResult(UserTestResult result) {
        userResults.put(result.getUserName(), result);
    }

    public Map<String, UserTestResult> getUserResults() {
        return Collections.unmodifiableMap(userResults);
    }

    /** Reason code: the tester stopped the run before this test. */
    static final String STOPPED = "STOPPED";

    /** Reason code: the run used all of its request budget before this test. */
    static final String REQUEST_BUDGET = "REQUEST_BUDGET";

    // True for a reason that ends a run. Such a test was never sent.
    private static boolean endsRun(String reason) {
        return STOPPED.equals(reason)
                || REQUEST_BUDGET.equals(reason)
                || ModeGuard.SAFE_MODE.equals(reason)
                || ModeGuard.PROTECTED_MODE.equals(reason);
    }

    /** True when Stop, the ZAP mode or the request budget prevented one or more tests. */
    boolean isIncomplete() {
        return endsRun(unauthenticatedReasons)
                || userResults.values().stream().anyMatch(r -> endsRun(r.getReasonCodes()));
    }

    /** Returns the worst-case enforcement status across all tests, ignoring DISABLED/SKIPPED. */
    public EnforcementStatus getWorstStatus() {
        EnforcementStatus worst = null;
        boolean sawSkipped = false;
        boolean userSkipped = false;
        boolean userTested = false;

        if (unauthenticatedStatus != null) {
            if (unauthenticatedStatus == EnforcementStatus.SKIPPED) {
                sawSkipped = true;
            } else if (unauthenticatedStatus != EnforcementStatus.DISABLED) {
                worst = unauthenticatedStatus;
            }
        }

        for (UserTestResult r : userResults.values()) {
            EnforcementStatus s = r.getStatus();
            if (s == EnforcementStatus.DISABLED) {
                continue;
            }
            if (s == EnforcementStatus.SKIPPED) {
                sawSkipped = true;
                userSkipped = true;
                continue;
            }
            userTested = true;
            worst = worst == null ? s : worseOf(worst, s);
        }

        // Do not show "Enforced" when no test user ran. Only the unauthenticated replay ran.
        // Do not show it when the run ended before all tests.
        if (((userSkipped && !userTested) || isIncomplete())
                && worst == EnforcementStatus.ENFORCED) {
            return EnforcementStatus.SKIPPED;
        }

        if (worst != null) {
            return worst;
        }
        return sawSkipped ? EnforcementStatus.SKIPPED : EnforcementStatus.DISABLED;
    }

    private static EnforcementStatus worseOf(EnforcementStatus a, EnforcementStatus b) {
        return rank(a) >= rank(b) ? a : b;
    }

    private static int rank(EnforcementStatus status) {
        if (status == null) {
            return -1;
        }
        switch (status) {
            case BYPASSED:
                return 5;
            case INVALID_SESSION:
                return 4;
            case UNDETERMINED:
                return 3;
            case ENFORCED:
                return 2;
            case SKIPPED:
                return 1;
            case DISABLED:
            default:
                return 0;
        }
    }

    /**
     * Renames a user in this result's user results map.
     *
     * @param oldName The current user name.
     * @param newName The new user name.
     */
    public synchronized void renameUser(String oldName, String newName) {
        UserTestResult result = userResults.get(oldName);
        if (result != null) {
            result.setUserName(newName);
            userResults.remove(oldName);
            userResults.put(newName, result);
        }
    }
}
