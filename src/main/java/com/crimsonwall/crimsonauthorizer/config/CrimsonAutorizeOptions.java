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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.parosproxy.paros.common.AbstractParam;
import com.crimsonwall.crimsonauthorizer.AccessMatrixRule;
import com.crimsonwall.crimsonauthorizer.AuthCredentials;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule.RuleType;
import com.crimsonwall.crimsonauthorizer.InterceptionFilterRule;
import com.crimsonwall.crimsonauthorizer.InterceptionFilterRule.FilterType;

/** Persistent configuration for the Crimson Authorizer add-on. */
public class CrimsonAutorizeOptions extends AbstractParam {

    private static final String BASE_KEY = "crimsonautorize";

    private static final String SKIP_204_KEY = BASE_KEY + ".skip204";
    /** Legacy key kept as fallback for existing configurations. */
    private static final String IGNORE_304_KEY = BASE_KEY + ".ignore304";
    private static final String TEST_UNAUTH_KEY = BASE_KEY + ".testUnauthenticated";
    private static final String USE_AND_LOGIC_KEY = BASE_KEY + ".useAndLogic";
    private static final String TEST_REQUESTER_KEY = BASE_KEY + ".testRequester";
    private static final String ONLY_IN_SCOPE_KEY = BASE_KEY + ".onlyInScope";
    private static final String SAFE_METHODS_ONLY_KEY = BASE_KEY + ".safeMethodsOnly";
    private static final String EXCLUDE_LOGOUT_PATHS_KEY = BASE_KEY + ".excludeLogoutPaths";
    private static final String FULL_TEST_DELAY_MS_KEY = BASE_KEY + ".fullTestDelayMs";
    private static final String REPLACE_DYNAMIC_TOKENS_KEY = BASE_KEY + ".replaceDynamicTokens";
    private static final String MAX_REQUESTS_PER_RUN_KEY = BASE_KEY + ".maxRequestsPerRun";
    private static final String ALLOWED_HOSTS_KEY = BASE_KEY + ".allowedHosts";
    private static final String ALLOW_DESTRUCTIVE_KEY = BASE_KEY + ".allowDestructiveOperations";
    private static final String USE_ZAP_USERS_KEY = BASE_KEY + ".useZapUsers";
    private static final String PROBE_SAFE_METHODS_KEY = BASE_KEY + ".probeSafeMethods";
    private static final String ID_ENUMERATION_RADIUS_KEY = BASE_KEY + ".idEnumerationRadius";
    private static final String AUTH_HEADERS_KEY = BASE_KEY + ".authHeadersToStrip";
    /** Old key with a comma-separated list. It is only read, then removed at the next save. */
    private static final String AUTH_HEADERS_REGEX_KEY = BASE_KEY + ".authHeaderRegexToStrip";
    /** One pattern on each line, because a pattern can contain a comma. */
    private static final String AUTH_HEADERS_REGEX_LINES_KEY = BASE_KEY + ".authHeaderRegexLines";
    private static final String EXCLUDE_EXTENSIONS_KEY = BASE_KEY + ".excludeExtensions";
    private static final String UNAUTH_DETECTOR_RULES_KEY = BASE_KEY + ".unauthDetectorRules";
    private static final String INTERCEPTION_FILTER_RULES_KEY = BASE_KEY + ".interceptionFilterRules";
    private static final String ACCESS_MATRIX_RULES_KEY = BASE_KEY + ".accessMatrixRules";
    private static final String MAX_MESSAGE_SIZE_KEY = BASE_KEY + ".maxMessageSize";
    private static final String MAX_RESULTS_KEY = BASE_KEY + ".maxResults";
    private static final String ENABLE_ALERTS_KEY = BASE_KEY + ".enableAlerts";
    private static final String DEDUPLICATE_REQUESTS_KEY = BASE_KEY + ".deduplicateRequests";
    private static final String DEDUPLICATION_WINDOW_MS_KEY = BASE_KEY + ".deduplicationWindowMs";
    private static final String DEDUPLICATION_INCLUDE_BODY_KEY = BASE_KEY + ".deduplicationIncludeBody";
    private static final String BODY_SIMILARITY_THRESHOLD_KEY = BASE_KEY + ".bodySimilarityThreshold";
    private static final String BODY_STRIP_REGEXES_KEY = BASE_KEY + ".bodyStripRegexes";
    /** Legacy key — users are no longer persisted; cleared on startup to remove stale credentials. */
    private static final String LEGACY_USERS_KEY = BASE_KEY + ".users";
    private static final String DEFAULT_AUTH_HEADERS =
            "Cookie,Authorization,If-None-Match,If-Modified-Since,If-Range,If-Match";
    private static final String DEFAULT_AUTH_HEADERS_REGEX = "";
    private static final String DEFAULT_EXCLUDE_EXTENSIONS =
            "js,wasm,woff2,woff,ttf,otf,css,jpg,jpeg,png,gif,bmp,svg,ico,webp,mp4,avi,mov,wmv,flv,webm,mkv,mp3,wav,ogg,mid,aac,flac";

    // Default limits (in MB for message size)
    private static final int DEFAULT_MAX_MESSAGE_SIZE_MB = 2;
    private static final int DEFAULT_MAX_RESULTS = 10000;

    private volatile boolean skipNoContent;
    private volatile boolean testUnauthenticated;
    private volatile boolean useAndLogic;
    private volatile boolean testRequester;
    private volatile boolean onlyInScope;
    private volatile boolean safeMethodsOnly;
    private volatile boolean excludeLogoutPaths;
    private volatile int fullTestDelayMs;
    private volatile boolean replaceDynamicTokens;
    private volatile int maxRequestsPerRun;
    private volatile String allowedHosts;
    private volatile boolean allowDestructiveOperations;
    private volatile boolean useZapUsers;
    private volatile boolean probeSafeMethods;
    private volatile int idEnumerationRadius;
    private volatile boolean enableAlerts;
    private volatile boolean deduplicateRequests;
    private volatile int deduplicationWindowMs; // milliseconds
    private volatile boolean deduplicationIncludeBody;
    private volatile int bodySimilarityThreshold; // percent
    private volatile String bodyStripRegexes;
    private volatile int maxMessageSize; // in bytes
    private volatile int maxResults;

    private final List<String> authHeadersToStrip = new CopyOnWriteArrayList<>();
    private final List<String> authHeaderRegexToStrip = new CopyOnWriteArrayList<>();
    private final List<String> excludeExtensions = new CopyOnWriteArrayList<>();

    private final List<EnforcementDetectorRule> unauthDetectorRules = new CopyOnWriteArrayList<>();
    private final List<InterceptionFilterRule> interceptionFilterRules = new CopyOnWriteArrayList<>();
    private final List<AccessMatrixRule> accessMatrixRules = new CopyOnWriteArrayList<>();
    private final List<AuthCredentials> users = new CopyOnWriteArrayList<>();

    private CrimsonAutorizeOptionsPanel optionsPanel;

    public CrimsonAutorizeOptions() {
        this.skipNoContent = true;
        this.testUnauthenticated = true;
        this.useAndLogic = false;
        this.testRequester = false;
        this.onlyInScope = true;
        this.safeMethodsOnly = true;
        this.excludeLogoutPaths = true;
        this.fullTestDelayMs = 0;
        this.replaceDynamicTokens = true;
        this.maxRequestsPerRun = 1000;
        this.allowedHosts = "";
        this.allowDestructiveOperations = false;
        this.useZapUsers = false;
        this.probeSafeMethods = false;
        this.idEnumerationRadius = 0;
        this.enableAlerts = true;
        this.deduplicateRequests = true;
        this.deduplicationWindowMs = 5000; // 5 seconds default
        this.deduplicationIncludeBody = false;
        this.bodySimilarityThreshold = 100; // Exact match by default
        this.bodyStripRegexes = "";
        this.maxMessageSize = DEFAULT_MAX_MESSAGE_SIZE_MB * 1024 * 1024;
        this.maxResults = DEFAULT_MAX_RESULTS;
        authHeadersToStrip.addAll(
                Arrays.asList(
                        "Cookie", "Authorization", "If-None-Match",
                        "If-Modified-Since", "If-Range", "If-Match"));
    }

    @Override
    protected synchronized void parse() {
        if (getConfig().containsKey(SKIP_204_KEY)) {
            skipNoContent = getConfig().getBoolean(SKIP_204_KEY, true);
        } else {
            skipNoContent = getConfig().getBoolean(IGNORE_304_KEY, true);
        }
        getConfig().clearProperty(IGNORE_304_KEY);
        testUnauthenticated = getConfig().getBoolean(TEST_UNAUTH_KEY, true);
        useAndLogic = getConfig().getBoolean(USE_AND_LOGIC_KEY, false);
        testRequester = getConfig().getBoolean(TEST_REQUESTER_KEY, false);
        onlyInScope = getConfig().getBoolean(ONLY_IN_SCOPE_KEY, true);
        safeMethodsOnly = getConfig().getBoolean(SAFE_METHODS_ONLY_KEY, true);
        excludeLogoutPaths = getConfig().getBoolean(EXCLUDE_LOGOUT_PATHS_KEY, true);
        fullTestDelayMs = clamp(getConfig().getInt(FULL_TEST_DELAY_MS_KEY, 0), 0, 5000);
        replaceDynamicTokens = getConfig().getBoolean(REPLACE_DYNAMIC_TOKENS_KEY, true);
        maxRequestsPerRun = clamp(getConfig().getInt(MAX_REQUESTS_PER_RUN_KEY, 1000), 0, 100000);
        allowedHosts = getConfig().getString(ALLOWED_HOSTS_KEY, "");
        allowDestructiveOperations = getConfig().getBoolean(ALLOW_DESTRUCTIVE_KEY, false);
        useZapUsers = getConfig().getBoolean(USE_ZAP_USERS_KEY, false);
        probeSafeMethods = getConfig().getBoolean(PROBE_SAFE_METHODS_KEY, false);
        idEnumerationRadius =
                clamp(getConfig().getInt(ID_ENUMERATION_RADIUS_KEY, 0), 0, 5);
        enableAlerts = getConfig().getBoolean(ENABLE_ALERTS_KEY, true);
        deduplicateRequests = getConfig().getBoolean(DEDUPLICATE_REQUESTS_KEY, true);
        deduplicationWindowMs = clamp(getConfig().getInt(DEDUPLICATION_WINDOW_MS_KEY, 5000), 1000, 60000);
        deduplicationIncludeBody = getConfig().getBoolean(DEDUPLICATION_INCLUDE_BODY_KEY, false);
        bodySimilarityThreshold = clamp(getConfig().getInt(BODY_SIMILARITY_THRESHOLD_KEY, 100), 0, 100);
        bodyStripRegexes = getConfig().getString(BODY_STRIP_REGEXES_KEY, "");

        // Read limits - convert MB to bytes
        int maxSizeMb = clamp(getConfig().getInt(MAX_MESSAGE_SIZE_KEY, DEFAULT_MAX_MESSAGE_SIZE_MB), 1, 100);
        maxMessageSize = maxSizeMb * 1024 * 1024;
        maxResults = clamp(getConfig().getInt(MAX_RESULTS_KEY, DEFAULT_MAX_RESULTS), 100, 100000);

        String headersStr = getConfig().getString(AUTH_HEADERS_KEY, DEFAULT_AUTH_HEADERS);
        authHeadersToStrip.clear();
        if (headersStr != null) {
            for (String h : headersStr.split(",")) {
                String trimmed = h.trim();
                if (!trimmed.isEmpty()) {
                    authHeadersToStrip.add(trimmed);
                }
            }
        }

        loadAuthHeaderRegex();

        String extensionsStr = getConfig().getString(EXCLUDE_EXTENSIONS_KEY, DEFAULT_EXCLUDE_EXTENSIONS);
        excludeExtensions.clear();
        if (extensionsStr != null) {
            for (String ext : extensionsStr.split(",")) {
                String trimmed = normalizeExtension(ext);
                if (!trimmed.isEmpty()) {
                    excludeExtensions.add(trimmed);
                }
            }
        }

        // Users are never persisted — wipe any stale credential data left by older versions.
        getConfig().clearProperty(LEGACY_USERS_KEY);
        users.clear();
        loadUnauthDetectorRules();
        loadInterceptionFilterRules();
        loadAccessMatrixRules();
    }

    private void loadAuthHeaderRegex() {
        List<String> patterns;
        if (getConfig().containsKey(AUTH_HEADERS_REGEX_LINES_KEY)) {
            patterns =
                    Arrays.asList(
                            getConfig().getString(AUTH_HEADERS_REGEX_LINES_KEY, "").split("\n"));
        } else {
            patterns =
                    splitOldRegexList(
                            getConfig()
                                    .getString(AUTH_HEADERS_REGEX_KEY, DEFAULT_AUTH_HEADERS_REGEX));
        }
        authHeaderRegexToStrip.clear();
        for (String pattern : patterns) {
            String trimmed = pattern.trim();
            if (!trimmed.isEmpty()) {
                authHeaderRegexToStrip.add(trimmed);
            }
        }
    }

    // Splits the old value at each comma that is not inside {} or []. A comma inside them is a
    // part of the pattern, for example in "{1,3}".
    private static List<String> splitOldRegexList(String value) {
        List<String> patterns = new ArrayList<>();
        int depth = 0;
        int start = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == '{' || c == '[') {
                depth++;
            } else if ((c == '}' || c == ']') && depth > 0) {
                depth--;
            } else if (c == ',' && depth == 0) {
                patterns.add(value.substring(start, i));
                start = i + 1;
            }
        }
        patterns.add(value.substring(start));
        return patterns;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static String normalizeExtension(String ext) {
        if (ext == null) {
            return "";
        }
        String trimmed = ext.trim().toLowerCase();
        if (trimmed.startsWith(".")) {
            trimmed = trimmed.substring(1);
        }
        return trimmed;
    }

    // --- JSON Serialization ---

    private void loadUnauthDetectorRules() {
        unauthDetectorRules.clear();
        String json = getConfig().getString(UNAUTH_DETECTOR_RULES_KEY, "");
        if (json == null || json.isEmpty()) {
            return;
        }
        try {
            JSONArray arr = JSONArray.fromObject(json);
            for (Object obj : arr) {
                unauthDetectorRules.add(detectorRuleFromJson((JSONObject) obj));
            }
        } catch (Exception e) {
            unauthDetectorRules.clear();
        }
    }

    private void saveUnauthDetectorRules() {
        JSONArray arr = new JSONArray();
        for (EnforcementDetectorRule rule : unauthDetectorRules) {
            arr.add(detectorRuleToJson(rule));
        }
        getConfig().setProperty(UNAUTH_DETECTOR_RULES_KEY, arr.toString());
    }

    private void loadInterceptionFilterRules() {
        interceptionFilterRules.clear();
        String json = getConfig().getString(INTERCEPTION_FILTER_RULES_KEY, "");
        if (json == null || json.isEmpty()) {
            return;
        }
        try {
            JSONArray arr = JSONArray.fromObject(json);
            for (Object obj : arr) {
                interceptionFilterRules.add(filterRuleFromJson((JSONObject) obj));
            }
        } catch (Exception e) {
            interceptionFilterRules.clear();
        }
    }

    private void saveInterceptionFilterRules() {
        JSONArray arr = new JSONArray();
        for (InterceptionFilterRule rule : interceptionFilterRules) {
            arr.add(filterRuleToJson(rule));
        }
        getConfig().setProperty(INTERCEPTION_FILTER_RULES_KEY, arr.toString());
    }

    private void loadAccessMatrixRules() {
        accessMatrixRules.clear();
        String json = getConfig().getString(ACCESS_MATRIX_RULES_KEY, "");
        if (json == null || json.isEmpty()) return;
        try {
            JSONArray arr = JSONArray.fromObject(json);
            for (Object obj : arr) {
                JSONObject j = (JSONObject) obj;
                AccessMatrixRule.Expectation exp;
                try {
                    exp = AccessMatrixRule.Expectation.valueOf(j.optString("expectation", "DENY"));
                } catch (IllegalArgumentException e) {
                    exp = AccessMatrixRule.Expectation.DENY;
                }
                accessMatrixRules.add(new AccessMatrixRule(
                        j.optString("role", "*"),
                        j.optString("method", "*"),
                        j.optString("endpoint", "*"),
                        exp));
            }
        } catch (Exception e) {
            accessMatrixRules.clear();
        }
    }

    private void saveAccessMatrixRules() {
        JSONArray arr = new JSONArray();
        for (AccessMatrixRule rule : accessMatrixRules) {
            JSONObject j = new JSONObject();
            j.put("role", rule.getRole());
            j.put("method", rule.getMethod());
            j.put("endpoint", rule.getEndpointPattern());
            j.put("expectation", rule.getExpectation().name());
            arr.add(j);
        }
        getConfig().setProperty(ACCESS_MATRIX_RULES_KEY, arr.toString());
    }

    public List<AccessMatrixRule> getAccessMatrixRules() {
        return Collections.unmodifiableList(accessMatrixRules);
    }

    public synchronized void setAccessMatrixRules(List<AccessMatrixRule> rules) {
        accessMatrixRules.clear();
        if (rules != null) {
            for (AccessMatrixRule r : rules) if (r != null) accessMatrixRules.add(r.copy());
        }
        saveAccessMatrixRules();
    }

    private static JSONObject detectorRuleToJson(EnforcementDetectorRule rule) {
        JSONObject json = new JSONObject();
        json.put("type", rule.getType().name());
        json.put("pattern", rule.getPattern());
        json.put("enabled", rule.isEnabled());
        json.put("regexCaseSensitive", rule.isRegexCaseSensitive());
        return json;
    }

    private static EnforcementDetectorRule detectorRuleFromJson(JSONObject json) {
        EnforcementDetectorRule rule = new EnforcementDetectorRule();
        try {
            rule.setType(RuleType.valueOf(json.optString("type", "BODY_CONTAINS")));
        } catch (IllegalArgumentException e) {
            rule.setType(RuleType.BODY_CONTAINS);
        }
        rule.setPattern(json.optString("pattern", ""));
        rule.setEnabled(json.optBoolean("enabled", true));
        rule.setRegexCaseSensitive(json.optBoolean("regexCaseSensitive", false));
        return rule;
    }

    private static JSONObject filterRuleToJson(InterceptionFilterRule rule) {
        JSONObject json = new JSONObject();
        json.put("type", rule.getType().name());
        json.put("pattern", rule.getPattern());
        json.put("enabled", rule.isEnabled());
        return json;
    }

    private static InterceptionFilterRule filterRuleFromJson(JSONObject json) {
        InterceptionFilterRule rule = new InterceptionFilterRule();
        try {
            rule.setType(FilterType.valueOf(json.optString("type", "URL_CONTAINS")));
        } catch (IllegalArgumentException e) {
            rule.setType(FilterType.URL_CONTAINS);
        }
        rule.setPattern(json.optString("pattern", ""));
        rule.setEnabled(json.optBoolean("enabled", true));
        return rule;
    }

    // --- Simple Settings ---

    public boolean isSkipNoContent() {
        return skipNoContent;
    }

    public synchronized void setSkipNoContent(boolean skipNoContent) {
        this.skipNoContent = skipNoContent;
        getConfig().setProperty(SKIP_204_KEY, skipNoContent);
    }

    /** @deprecated Use {@link #isSkipNoContent()}. */
    @Deprecated
    public boolean isIgnore304() {
        return isSkipNoContent();
    }

    /** @deprecated Use {@link #setSkipNoContent(boolean)}. */
    @Deprecated
    public void setIgnore304(boolean value) {
        setSkipNoContent(value);
    }

    public boolean isTestUnauthenticated() {
        return testUnauthenticated;
    }

    public synchronized void setTestUnauthenticated(boolean testUnauthenticated) {
        this.testUnauthenticated = testUnauthenticated;
        getConfig().setProperty(TEST_UNAUTH_KEY, testUnauthenticated);
    }

    public boolean isUseAndLogic() {
        return useAndLogic;
    }

    public synchronized void setUseAndLogic(boolean useAndLogic) {
        this.useAndLogic = useAndLogic;
        getConfig().setProperty(USE_AND_LOGIC_KEY, useAndLogic);
    }

    public boolean isTestRequester() {
        return testRequester;
    }

    public synchronized void setTestRequester(boolean testRequester) {
        this.testRequester = testRequester;
        getConfig().setProperty(TEST_REQUESTER_KEY, testRequester);
    }

    public boolean isOnlyInScope() {
        return onlyInScope;
    }

    public synchronized void setOnlyInScope(boolean onlyInScope) {
        this.onlyInScope = onlyInScope;
        getConfig().setProperty(ONLY_IN_SCOPE_KEY, onlyInScope);
    }

    public boolean isSafeMethodsOnly() {
        return safeMethodsOnly;
    }

    public synchronized void setSafeMethodsOnly(boolean safeMethodsOnly) {
        this.safeMethodsOnly = safeMethodsOnly;
        getConfig().setProperty(SAFE_METHODS_ONLY_KEY, safeMethodsOnly);
    }

    public boolean isExcludeLogoutPaths() {
        return excludeLogoutPaths;
    }

    public synchronized void setExcludeLogoutPaths(boolean excludeLogoutPaths) {
        this.excludeLogoutPaths = excludeLogoutPaths;
        getConfig().setProperty(EXCLUDE_LOGOUT_PATHS_KEY, excludeLogoutPaths);
    }

    public int getFullTestDelayMs() {
        return fullTestDelayMs;
    }

    public synchronized void setFullTestDelayMs(int fullTestDelayMs) {
        this.fullTestDelayMs = clamp(fullTestDelayMs, 0, 5000);
        getConfig().setProperty(FULL_TEST_DELAY_MS_KEY, this.fullTestDelayMs);
    }

    public boolean isReplaceDynamicTokens() {
        return replaceDynamicTokens;
    }

    public synchronized void setReplaceDynamicTokens(boolean replaceDynamicTokens) {
        this.replaceDynamicTokens = replaceDynamicTokens;
        getConfig().setProperty(REPLACE_DYNAMIC_TOKENS_KEY, replaceDynamicTokens);
    }

    public int getMaxRequestsPerRun() {
        return maxRequestsPerRun;
    }

    public synchronized void setMaxRequestsPerRun(int maxRequestsPerRun) {
        this.maxRequestsPerRun = clamp(maxRequestsPerRun, 0, 100000);
        getConfig().setProperty(MAX_REQUESTS_PER_RUN_KEY, this.maxRequestsPerRun);
    }

    public String getAllowedHosts() {
        return allowedHosts;
    }

    public synchronized void setAllowedHosts(String allowedHosts) {
        this.allowedHosts = allowedHosts != null ? allowedHosts.trim() : "";
        getConfig().setProperty(ALLOWED_HOSTS_KEY, this.allowedHosts);
    }

    public synchronized List<String> getAllowedHostsList() {
        List<String> hosts = new ArrayList<>();
        if (allowedHosts != null) {
            for (String part : allowedHosts.split("[,\s]+")) {
                String trimmed = part.trim().toLowerCase();
                if (!trimmed.isEmpty()) {
                    hosts.add(trimmed);
                }
            }
        }
        return hosts;
    }

    public boolean isAllowDestructiveOperations() {
        return allowDestructiveOperations;
    }

    public synchronized void setAllowDestructiveOperations(boolean allowDestructiveOperations) {
        this.allowDestructiveOperations = allowDestructiveOperations;
        getConfig().setProperty(ALLOW_DESTRUCTIVE_KEY, allowDestructiveOperations);
    }

    public boolean isUseZapUsers() {
        return useZapUsers;
    }

    public synchronized void setUseZapUsers(boolean useZapUsers) {
        this.useZapUsers = useZapUsers;
        getConfig().setProperty(USE_ZAP_USERS_KEY, useZapUsers);
    }

    public boolean isProbeSafeMethods() {
        return probeSafeMethods;
    }

    public synchronized void setProbeSafeMethods(boolean probeSafeMethods) {
        this.probeSafeMethods = probeSafeMethods;
        getConfig().setProperty(PROBE_SAFE_METHODS_KEY, probeSafeMethods);
    }

    public int getIdEnumerationRadius() {
        return idEnumerationRadius;
    }

    public synchronized void setIdEnumerationRadius(int idEnumerationRadius) {
        this.idEnumerationRadius = clamp(idEnumerationRadius, 0, 5);
        getConfig().setProperty(ID_ENUMERATION_RADIUS_KEY, this.idEnumerationRadius);
    }

    public boolean isEnableAlerts() {
        return enableAlerts;
    }

    public synchronized void setEnableAlerts(boolean enableAlerts) {
        this.enableAlerts = enableAlerts;
        getConfig().setProperty(ENABLE_ALERTS_KEY, enableAlerts);
    }

    public boolean isDeduplicateRequests() {
        return deduplicateRequests;
    }

    public synchronized void setDeduplicateRequests(boolean deduplicateRequests) {
        this.deduplicateRequests = deduplicateRequests;
        getConfig().setProperty(DEDUPLICATE_REQUESTS_KEY, deduplicateRequests);
    }

    public int getDeduplicationWindowMs() {
        return deduplicationWindowMs;
    }

    public synchronized void setDeduplicationWindowMs(int deduplicationWindowMs) {
        this.deduplicationWindowMs = clamp(deduplicationWindowMs, 1000, 60000);
        getConfig().setProperty(DEDUPLICATION_WINDOW_MS_KEY, this.deduplicationWindowMs);
    }

    public int getDeduplicationWindowSeconds() {
        return Math.max(1, deduplicationWindowMs / 1000);
    }

    public void setDeduplicationWindowSeconds(int seconds) {
        setDeduplicationWindowMs(clamp(seconds, 1, 60) * 1000);
    }

    public boolean isDeduplicationIncludeBody() {
        return deduplicationIncludeBody;
    }

    public synchronized void setDeduplicationIncludeBody(boolean deduplicationIncludeBody) {
        this.deduplicationIncludeBody = deduplicationIncludeBody;
        getConfig().setProperty(DEDUPLICATION_INCLUDE_BODY_KEY, deduplicationIncludeBody);
    }

    public int getMaxMessageSize() {
        return maxMessageSize;
    }

    public int getMaxMessageSizeMb() {
        return maxMessageSize / (1024 * 1024);
    }

    public synchronized void setMaxMessageSizeMb(int maxSizeMb) {
        int clamped = clamp(maxSizeMb, 1, 100);
        this.maxMessageSize = clamped * 1024 * 1024;
        getConfig().setProperty(MAX_MESSAGE_SIZE_KEY, clamped);
    }

    public int getMaxResults() {
        return maxResults;
    }

    public synchronized void setMaxResults(int maxResults) {
        this.maxResults = clamp(maxResults, 100, 100000);
        getConfig().setProperty(MAX_RESULTS_KEY, this.maxResults);
    }

    public int getBodySimilarityThreshold() {
        return bodySimilarityThreshold;
    }

    public synchronized void setBodySimilarityThreshold(int bodySimilarityThreshold) {
        this.bodySimilarityThreshold = clamp(bodySimilarityThreshold, 0, 100);
        getConfig().setProperty(BODY_SIMILARITY_THRESHOLD_KEY, this.bodySimilarityThreshold);
    }

    public String getBodyStripRegexes() {
        return bodyStripRegexes;
    }

    public synchronized void setBodyStripRegexes(String bodyStripRegexes) {
        this.bodyStripRegexes = bodyStripRegexes != null ? bodyStripRegexes : "";
        getConfig().setProperty(BODY_STRIP_REGEXES_KEY, this.bodyStripRegexes);
    }

    public List<String> getAuthHeadersToStrip() {
        return Collections.unmodifiableList(authHeadersToStrip);
    }

    public synchronized void setAuthHeadersToStrip(List<String> headers) {
        authHeadersToStrip.clear();
        if (headers != null) {
            for (String h : headers) {
                if (h != null && !h.trim().isEmpty()) {
                    authHeadersToStrip.add(h.trim());
                }
            }
        }
        getConfig().setProperty(AUTH_HEADERS_KEY, String.join(",", authHeadersToStrip));
    }

    public List<String> getAuthHeaderRegexToStrip() {
        return Collections.unmodifiableList(authHeaderRegexToStrip);
    }

    public synchronized void setAuthHeaderRegexToStrip(List<String> patterns) {
        authHeaderRegexToStrip.clear();
        if (patterns != null) {
            for (String p : patterns) {
                if (p != null && !p.trim().isEmpty()) {
                    authHeaderRegexToStrip.add(p.trim());
                }
            }
        }
        getConfig()
                .setProperty(
                        AUTH_HEADERS_REGEX_LINES_KEY, String.join("\n", authHeaderRegexToStrip));
        getConfig().clearProperty(AUTH_HEADERS_REGEX_KEY);
    }

    public List<String> getExcludeExtensions() {
        return Collections.unmodifiableList(excludeExtensions);
    }

    public synchronized void setExcludeExtensions(List<String> extensions) {
        excludeExtensions.clear();
        if (extensions != null) {
            for (String ext : extensions) {
                String trimmed = normalizeExtension(ext);
                if (!trimmed.isEmpty()) {
                    excludeExtensions.add(trimmed);
                }
            }
        }
        getConfig().setProperty(EXCLUDE_EXTENSIONS_KEY, String.join(",", excludeExtensions));
    }

    // --- Complex Setting Persistence ---

    public List<EnforcementDetectorRule> getUnauthDetectorRules() {
        return Collections.unmodifiableList(unauthDetectorRules);
    }

    public synchronized void setUnauthDetectorRules(List<EnforcementDetectorRule> rules) {
        unauthDetectorRules.clear();
        if (rules != null) {
            for (EnforcementDetectorRule rule : rules) {
                if (rule != null) {
                    unauthDetectorRules.add(rule.copy());
                }
            }
        }
        saveUnauthDetectorRules();
    }

    public List<InterceptionFilterRule> getInterceptionFilterRules() {
        return Collections.unmodifiableList(interceptionFilterRules);
    }

    public synchronized void setInterceptionFilterRules(List<InterceptionFilterRule> rules) {
        interceptionFilterRules.clear();
        if (rules != null) {
            for (InterceptionFilterRule rule : rules) {
                if (rule != null) {
                    interceptionFilterRules.add(rule.copy());
                }
            }
        }
        saveInterceptionFilterRules();
    }

    public List<AuthCredentials> getUsers() {
        return Collections.unmodifiableList(users);
    }

    public synchronized boolean addUser(AuthCredentials user) {
        if (user == null || user.getUserName() == null || user.getUserName().trim().isEmpty()) {
            return false;
        }
        for (AuthCredentials existing : users) {
            if (existing.getUserName().equals(user.getUserName())) {
                return false;
            }
        }
        users.add(user);
        return true;
    }

    public synchronized void removeUser(String userName) {
        if (userName == null) {
            return;
        }
        users.removeIf(u -> u.getUserName().equals(userName));
    }

    /** Removes all users. Credentials must not move to another session. */
    public synchronized void clearUsers() {
        users.clear();
    }

    public synchronized boolean hasUser(String userName) {
        if (userName == null) {
            return false;
        }
        for (AuthCredentials u : users) {
            if (u.getUserName().equals(userName)) {
                return true;
            }
        }
        return false;
    }

    public CrimsonAutorizeOptionsPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new CrimsonAutorizeOptionsPanel(this);
        }
        return optionsPanel;
    }
}
