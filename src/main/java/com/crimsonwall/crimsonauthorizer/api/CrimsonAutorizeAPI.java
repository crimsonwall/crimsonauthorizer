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
package com.crimsonwall.crimsonauthorizer.api;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import com.crimsonwall.crimsonauthorizer.AuthCredentials;
import com.crimsonwall.crimsonauthorizer.AuthorizationResult;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule;
import com.crimsonwall.crimsonauthorizer.EnforcementDetectorRule.RuleType;
import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;
import com.crimsonwall.crimsonauthorizer.InterceptionFilterRule;
import com.crimsonwall.crimsonauthorizer.InterceptionFilterRule.FilterType;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/** ZAP API endpoints for Crimson Authorizer automation. */
public final class CrimsonAutorizeAPI extends ApiImplementor {

    private static final String PREFIX = "crimsonautorize";

    // Actions
    private static final String ACTION_START = "start";
    private static final String ACTION_STOP = "stop";
    private static final String ACTION_CLEAR = "clearResults";
    private static final String ACTION_ADD_USER = "addUser";
    private static final String ACTION_REMOVE_USER = "removeUser";
    private static final String ACTION_RUN_FULL_TEST = "runFullTest";
    private static final String ACTION_CANCEL_FULL_TEST = "cancelFullTest";
    private static final String ACTION_RETEST = "retest";
    private static final String ACTION_SET_TEST_UNAUTHENTICATED = "setTestUnauthenticated";
    private static final String ACTION_SET_ENABLE_ALERTS = "setEnableAlerts";
    private static final String ACTION_SET_DEDUPLICATE_REQUESTS = "setDeduplicateRequests";
    private static final String ACTION_SET_DEDUPLICATION_WINDOW_MS = "setDeduplicationWindowMs";
    private static final String ACTION_SET_DEDUPLICATION_INCLUDE_BODY = "setDeduplicationIncludeBody";
    private static final String ACTION_SET_SKIP_NO_CONTENT = "setSkipNoContent";
    private static final String ACTION_SET_IGNORE_304 = "setIgnore304";
    private static final String ACTION_SET_ONLY_IN_SCOPE = "setOnlyInScope";
    private static final String ACTION_SET_SAFE_METHODS_ONLY = "setSafeMethodsOnly";
    private static final String ACTION_SET_EXCLUDE_LOGOUT_PATHS = "setExcludeLogoutPaths";
    private static final String ACTION_SET_FULL_TEST_DELAY_MS = "setFullTestDelayMs";
    private static final String ACTION_SET_REPLACE_DYNAMIC_TOKENS = "setReplaceDynamicTokens";
    private static final String ACTION_SET_TEST_REQUESTER = "setTestRequester";
    private static final String ACTION_SET_USE_AND_LOGIC = "setUseAndLogic";
    private static final String ACTION_SET_MAX_MESSAGE_SIZE_MB = "setMaxMessageSizeMb";
    private static final String ACTION_SET_MAX_RESULTS = "setMaxResults";
    private static final String ACTION_SET_BODY_SIMILARITY_THRESHOLD = "setBodySimilarityThreshold";
    private static final String ACTION_SET_BODY_STRIP_REGEXES = "setBodyStripRegexes";
    private static final String ACTION_SET_AUTH_HEADERS_TO_STRIP = "setAuthHeadersToStrip";
    private static final String ACTION_SET_AUTH_HEADER_REGEX_TO_STRIP = "setAuthHeaderRegexToStrip";
    private static final String ACTION_SET_EXCLUDE_EXTENSIONS = "setExcludeExtensions";
    private static final String ACTION_ADD_UNAUTH_DETECTOR_RULE = "addUnauthDetectorRule";
    private static final String ACTION_CLEAR_UNAUTH_DETECTOR_RULES = "clearUnauthDetectorRules";
    private static final String ACTION_ADD_INTERCEPTION_FILTER = "addInterceptionFilter";
    private static final String ACTION_CLEAR_INTERCEPTION_FILTERS = "clearInterceptionFilters";

    // Views
    private static final String VIEW_RESULTS = "results";
    private static final String VIEW_STATUS = "status";
    private static final String VIEW_USERS = "users";
    private static final String VIEW_FULL_TEST_STATUS = "fullTestStatus";
    private static final String VIEW_RESULTS_JSON = "resultsJson";
    private static final String VIEW_OPTIONS = "options";

    private final ExtensionCrimsonAutorize extension;

    public CrimsonAutorizeAPI(ExtensionCrimsonAutorize extension) {
        this.extension = extension;

        // Core actions
        addApiAction(new ApiAction(ACTION_START));
        addApiAction(new ApiAction(ACTION_STOP));
        addApiAction(new ApiAction(ACTION_CLEAR));
        addApiAction(new ApiAction(
                ACTION_ADD_USER,
                new String[] {"name"},
                new String[] {"headers", "enabled", "validationEnabled", "validationUrl", "validationRegex", "hosts"}));
        addApiAction(new ApiAction(ACTION_REMOVE_USER, new String[] {"name"}));
        addApiAction(new ApiAction(ACTION_RETEST, new String[] {"id"}));

        // Full test actions
        addApiAction(new ApiAction(ACTION_RUN_FULL_TEST, new String[] {}, new String[] {"inScopeOnly"}));
        addApiAction(new ApiAction(ACTION_CANCEL_FULL_TEST));

        // Option setters
        addApiAction(new ApiAction(ACTION_SET_TEST_UNAUTHENTICATED, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_ENABLE_ALERTS, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_DEDUPLICATE_REQUESTS, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_DEDUPLICATION_WINDOW_MS, new String[] {"milliseconds"}));
        addApiAction(new ApiAction(ACTION_SET_DEDUPLICATION_INCLUDE_BODY, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_SKIP_NO_CONTENT, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_IGNORE_304, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_ONLY_IN_SCOPE, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_SAFE_METHODS_ONLY, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_EXCLUDE_LOGOUT_PATHS, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_FULL_TEST_DELAY_MS, new String[] {"milliseconds"}));
        addApiAction(new ApiAction(ACTION_SET_REPLACE_DYNAMIC_TOKENS, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_TEST_REQUESTER, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_USE_AND_LOGIC, new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_SET_MAX_MESSAGE_SIZE_MB, new String[] {"megabytes"}));
        addApiAction(new ApiAction(ACTION_SET_MAX_RESULTS, new String[] {"maxResults"}));
        addApiAction(new ApiAction(ACTION_SET_BODY_SIMILARITY_THRESHOLD, new String[] {"threshold"}));
        addApiAction(new ApiAction(ACTION_SET_BODY_STRIP_REGEXES, new String[] {"regexes"}));
        addApiAction(new ApiAction(ACTION_SET_AUTH_HEADERS_TO_STRIP, new String[] {"headers"}));
        addApiAction(new ApiAction(ACTION_SET_AUTH_HEADER_REGEX_TO_STRIP, new String[] {"patterns"}));
        addApiAction(new ApiAction(ACTION_SET_EXCLUDE_EXTENSIONS, new String[] {"extensions"}));
        addApiAction(new ApiAction(
                ACTION_ADD_UNAUTH_DETECTOR_RULE,
                new String[] {"type", "pattern"},
                new String[] {"enabled", "caseSensitive"}));
        addApiAction(new ApiAction(ACTION_CLEAR_UNAUTH_DETECTOR_RULES));
        addApiAction(new ApiAction(
                ACTION_ADD_INTERCEPTION_FILTER,
                new String[] {"type", "pattern"},
                new String[] {"enabled"}));
        addApiAction(new ApiAction(ACTION_CLEAR_INTERCEPTION_FILTERS));

        // Views
        addApiView(new ApiView(VIEW_RESULTS));
        addApiView(new ApiView(VIEW_STATUS));
        addApiView(new ApiView(VIEW_USERS));
        addApiView(new ApiView(VIEW_FULL_TEST_STATUS));
        addApiView(new ApiView(VIEW_RESULTS_JSON));
        addApiView(new ApiView(VIEW_OPTIONS));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_START:
                extension.startTesting();
                return ApiResponseElement.OK;

            case ACTION_STOP:
                extension.stopTesting();
                return ApiResponseElement.OK;

            case ACTION_CLEAR:
                extension.clearResults();
                return ApiResponseElement.OK;

            case ACTION_ADD_USER:
                {
                    String userName = requireString(params, "name");
                    if (!extension.getOptions().getUsers().isEmpty()
                            && extension.getOptions().hasUser(userName)) {
                        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "duplicate user name");
                    }
                    AuthCredentials creds = new AuthCredentials(userName);
                    if (params.has("headers")) {
                        String headersStr = params.getString("headers");
                        String parseError = parseHeaders(creds, headersStr);
                        if (parseError != null) {
                            throw new ApiException(
                                    ApiException.Type.ILLEGAL_PARAMETER, "headers: " + parseError);
                        }
                    }
                    // The hosts that can get the credentials of this user.
                    if (params.has("hosts")) {
                        creds.setAllowedHosts(params.optString("hosts", ""));
                    }
                    if (params.has("enabled")) {
                        creds.setEnabled(getBooleanParam(params, "enabled"));
                    }
                    if (params.has("validationEnabled")) {
                        creds.setValidationEnabled(getBooleanParam(params, "validationEnabled"));
                    }
                    if (params.has("validationUrl")) {
                        creds.setValidationUrl(params.optString("validationUrl", ""));
                    }
                    if (params.has("validationRegex")) {
                        creds.setValidationMatchRegex(params.optString("validationRegex", ""));
                    }
                    if (!extension.getOptions().addUser(creds)) {
                        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "duplicate user name");
                    }
                    extension.refreshUsersTab();
                    extension.refreshTableColumns();
                    return ApiResponseElement.OK;
                }

            case ACTION_REMOVE_USER:
                {
                    String userName = requireString(params, "name");
                    extension.removeUser(userName);
                    return ApiResponseElement.OK;
                }

            case ACTION_RETEST:
                {
                    int id = getIntParam(params, "id");
                    AuthorizationResult target = null;
                    for (AuthorizationResult result : extension.getResults()) {
                        if (result.getId() == id) {
                            target = result;
                            break;
                        }
                    }
                    if (target == null) {
                        throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "result id " + id);
                    }
                    // Tell the caller why nothing runs.
                    String refused = target.getOriginalMessage() == null
                            ? null
                            : extension.getModeRefusal(target.getOriginalMessage());
                    if (refused != null) {
                        throw new ApiException(
                                ApiException.Type.MODE_VIOLATION,
                                "Not sent, the ZAP mode does not permit it: " + refused);
                    }
                    extension.retest(target);
                    return ApiResponseElement.OK;
                }

            case ACTION_RUN_FULL_TEST:
                {
                    boolean inScopeOnly = params.has("inScopeOnly")
                            ? getBooleanParam(params, "inScopeOnly")
                            : true;
                    if (extension.isSafeModeActive()) {
                        throw new ApiException(
                                ApiException.Type.MODE_VIOLATION,
                                "ZAP is in Safe mode, so nothing is tested");
                    }
                    // Tell the caller why nothing can be tested.
                    if (extension.isScopeMissing()) {
                        throw new ApiException(
                                ApiException.Type.BAD_EXTERNAL_DATA,
                                "No scope and no allowed host are set, so nothing is tested");
                    }
                    int count = extension.testAllInScopeUrls(inScopeOnly);
                    Map<String, String> result = new HashMap<>();
                    result.put("urlsQueued", String.valueOf(count));
                    return new ApiResponseSet<>("runFullTest", result);
                }

            case ACTION_CANCEL_FULL_TEST:
                extension.cancelFullTest();
                return ApiResponseElement.OK;

            case ACTION_SET_TEST_UNAUTHENTICATED:
                extension.getOptions().setTestUnauthenticated(getBooleanParam(params, "enabled"));
                extension.refreshTableColumns();
                return ApiResponseElement.OK;

            case ACTION_SET_ENABLE_ALERTS:
                extension.getOptions().setEnableAlerts(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_DEDUPLICATE_REQUESTS:
                extension.getOptions().setDeduplicateRequests(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_DEDUPLICATION_WINDOW_MS:
                extension.getOptions().setDeduplicationWindowMs(getIntParam(params, "milliseconds"));
                return ApiResponseElement.OK;

            case ACTION_SET_DEDUPLICATION_INCLUDE_BODY:
                extension.getOptions()
                        .setDeduplicationIncludeBody(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_SKIP_NO_CONTENT:
            case ACTION_SET_IGNORE_304:
                extension.getOptions().setSkipNoContent(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_ONLY_IN_SCOPE:
                extension.getOptions().setOnlyInScope(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_SAFE_METHODS_ONLY:
                extension.getOptions().setSafeMethodsOnly(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_EXCLUDE_LOGOUT_PATHS:
                extension.getOptions()
                        .setExcludeLogoutPaths(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_FULL_TEST_DELAY_MS:
                extension.getOptions().setFullTestDelayMs(getIntParam(params, "milliseconds"));
                return ApiResponseElement.OK;

            case ACTION_SET_REPLACE_DYNAMIC_TOKENS:
                extension.getOptions()
                        .setReplaceDynamicTokens(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_TEST_REQUESTER:
                extension.getOptions().setTestRequester(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_USE_AND_LOGIC:
                extension.getOptions().setUseAndLogic(getBooleanParam(params, "enabled"));
                return ApiResponseElement.OK;

            case ACTION_SET_MAX_MESSAGE_SIZE_MB:
                extension.getOptions().setMaxMessageSizeMb(getIntParam(params, "megabytes"));
                return ApiResponseElement.OK;

            case ACTION_SET_MAX_RESULTS:
                extension.getOptions().setMaxResults(getIntParam(params, "maxResults"));
                extension.refreshTableColumns();
                return ApiResponseElement.OK;

            case ACTION_SET_BODY_SIMILARITY_THRESHOLD:
                extension.getOptions().setBodySimilarityThreshold(getIntParam(params, "threshold"));
                return ApiResponseElement.OK;

            case ACTION_SET_BODY_STRIP_REGEXES:
                extension.getOptions().setBodyStripRegexes(params.optString("regexes", ""));
                return ApiResponseElement.OK;

            case ACTION_SET_AUTH_HEADERS_TO_STRIP:
                extension.getOptions()
                        .setAuthHeadersToStrip(parseListParam(params.optString("headers", "")));
                return ApiResponseElement.OK;

            case ACTION_SET_AUTH_HEADER_REGEX_TO_STRIP:
                extension.getOptions()
                        .setAuthHeaderRegexToStrip(parseListParam(params.optString("patterns", "")));
                return ApiResponseElement.OK;

            case ACTION_SET_EXCLUDE_EXTENSIONS:
                extension.getOptions()
                        .setExcludeExtensions(parseListParam(params.optString("extensions", "")));
                return ApiResponseElement.OK;

            case ACTION_ADD_UNAUTH_DETECTOR_RULE:
                {
                    RuleType type;
                    try {
                        type = RuleType.valueOf(requireString(params, "type").trim().toUpperCase());
                    } catch (IllegalArgumentException e) {
                        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "type");
                    }
                    String pattern = params.optString("pattern", "");
                    boolean enabled = !params.has("enabled") || getBooleanParam(params, "enabled");
                    boolean caseSensitive = params.has("caseSensitive")
                            && getBooleanParam(params, "caseSensitive");
                    EnforcementDetectorRule rule =
                            new EnforcementDetectorRule(type, pattern, enabled, caseSensitive);
                    if (!rule.validateRegex()) {
                        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "invalid regex");
                    }
                    List<EnforcementDetectorRule> rules =
                            new ArrayList<>(extension.getOptions().getUnauthDetectorRules());
                    rules.add(rule);
                    extension.getOptions().setUnauthDetectorRules(rules);
                    return ApiResponseElement.OK;
                }

            case ACTION_CLEAR_UNAUTH_DETECTOR_RULES:
                extension.getOptions().setUnauthDetectorRules(new ArrayList<>());
                return ApiResponseElement.OK;

            case ACTION_ADD_INTERCEPTION_FILTER:
                {
                    FilterType type;
                    try {
                        type = FilterType.valueOf(requireString(params, "type").trim().toUpperCase());
                    } catch (IllegalArgumentException e) {
                        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "type");
                    }
                    String pattern = params.optString("pattern", "");
                    boolean enabled = !params.has("enabled") || getBooleanParam(params, "enabled");
                    InterceptionFilterRule rule = new InterceptionFilterRule(type, pattern, enabled);
                    if ((type == FilterType.URL_REGEX || type == FilterType.URL_NOT_REGEX)
                            && rule.getCompiledRegex() == null) {
                        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "invalid regex");
                    }
                    List<InterceptionFilterRule> rules =
                            new ArrayList<>(extension.getOptions().getInterceptionFilterRules());
                    rules.add(rule);
                    extension.getOptions().setInterceptionFilterRules(rules);
                    return ApiResponseElement.OK;
                }

            case ACTION_CLEAR_INTERCEPTION_FILTERS:
                extension.getOptions().setInterceptionFilterRules(new ArrayList<>());
                return ApiResponseElement.OK;

            default:
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case VIEW_RESULTS:
                {
                    ApiResponseList list = new ApiResponseList("results");
                    for (AuthorizationResult result : extension.getResults()) {
                        Map<String, String> map = new HashMap<>();
                        map.put("id", String.valueOf(result.getId()));
                        map.put("timestamp", String.valueOf(result.getTimestamp()));
                        map.put("method", result.getMethod());
                        map.put("url", result.getUrl());
                        map.put("originalStatusCode", String.valueOf(result.getOriginalStatusCode()));
                        map.put("originalLength", String.valueOf(result.getOriginalResponseLength()));
                        map.put("worstStatus", result.getWorstStatus().getDisplayText());
                        if (result.getUnauthenticatedStatus() != null) {
                            map.put(
                                    "unauthenticatedStatus",
                                    result.getUnauthenticatedStatus().getDisplayText());
                        }
                        for (Map.Entry<String, AuthorizationResult.UserTestResult> entry :
                                result.getUserResults().entrySet()) {
                            String keyPrefix = "user_" + entry.getKey() + "_";
                            map.put(keyPrefix + "status", entry.getValue().getStatus().getDisplayText());
                            map.put(keyPrefix + "statusCode", String.valueOf(entry.getValue().getStatusCode()));
                            map.put(keyPrefix + "length", String.valueOf(entry.getValue().getResponseLength()));
                        }
                        list.addItem(new ApiResponseSet<>("result", map));
                    }
                    return list;
                }

            case VIEW_STATUS:
                {
                    Map<String, String> stats = new HashMap<>();
                    int enforced = 0, bypassed = 0, undetermined = 0, skipped = 0, disabled = 0,
                            invalidSession = 0;
                    for (AuthorizationResult result : extension.getResults()) {
                        switch (result.getWorstStatus()) {
                            case ENFORCED:
                                enforced++;
                                break;
                            case BYPASSED:
                                bypassed++;
                                break;
                            case UNDETERMINED:
                                undetermined++;
                                break;
                            case SKIPPED:
                                skipped++;
                                break;
                            case DISABLED:
                                disabled++;
                                break;
                            case INVALID_SESSION:
                                invalidSession++;
                                break;
                            default:
                                break;
                        }
                    }
                    stats.put("total", String.valueOf(extension.getResults().size()));
                    stats.put("enforced", String.valueOf(enforced));
                    stats.put("bypassed", String.valueOf(bypassed));
                    stats.put("undetermined", String.valueOf(undetermined));
                    stats.put("skipped", String.valueOf(skipped));
                    stats.put("disabled", String.valueOf(disabled));
                    stats.put("invalidSession", String.valueOf(invalidSession));
                    stats.put("active", String.valueOf(extension.isActive()));
                    // Counts and names that show what was not tested.
                    stats.put("safeMode", String.valueOf(extension.isSafeModeActive()));
                    stats.put("modeSkips", String.valueOf(extension.getModeSkips()));
                    stats.put("hostSkips", String.valueOf(extension.getHostSkips()));
                    stats.put("droppedRequests", String.valueOf(extension.getDroppedRequests()));
                    stats.put("usersWithoutHost",
                            String.join(",", extension.getUsersWithoutHost()));
                    stats.put("scopeMissing", String.valueOf(extension.isScopeMissing()));
                    stats.put("fullTestRunning", String.valueOf(extension.isFullTestRunning()));
                    stats.put("fullTestProgress", String.valueOf(extension.getFullTestProgress()));
                    return new ApiResponseSet<>("status", stats);
                }

            case VIEW_USERS:
                {
                    ApiResponseList list = new ApiResponseList("users");
                    for (AuthCredentials user : extension.getUsers()) {
                        Map<String, String> map = new HashMap<>();
                        map.put("name", user.getUserName());
                        map.put("enabled", String.valueOf(user.isEnabled()));
                        map.put("headerCount", String.valueOf(user.getHeaders().size()));
                        map.put("hosts", String.join(",", user.getAllowedHosts()));
                        map.put(
                                "validationEnabled",
                                String.valueOf(user.isValidationEnabled()));
                        map.put("detectorRuleCount", String.valueOf(user.getDetectorRules().size()));
                        map.put("matchReplaceRuleCount", String.valueOf(user.getMatchReplaceRules().size()));
                        list.addItem(new ApiResponseSet<>("user", map));
                    }
                    return list;
                }

            case VIEW_FULL_TEST_STATUS:
                {
                    Map<String, String> status = new HashMap<>();
                    status.put("running", String.valueOf(extension.isFullTestRunning()));
                    status.put("total", String.valueOf(extension.getFullTestTotal()));
                    status.put("completed", String.valueOf(extension.getFullTestCompleted()));
                    status.put("progress", String.valueOf(extension.getFullTestProgress()));
                    status.put("cancelled", String.valueOf(extension.isFullTestCancelled()));
                    return new ApiResponseSet<>("fullTestStatus", status);
                }

            case VIEW_RESULTS_JSON:
                {
                    ApiResponseList list = new ApiResponseList("results");
                    for (AuthorizationResult result : extension.getResults()) {
                        Map<String, Object> map = new HashMap<>();
                        map.put("id", result.getId());
                        map.put("timestamp", result.getTimestamp());
                        map.put("method", result.getMethod());
                        map.put("url", result.getUrl());
                        map.put("originalStatusCode", result.getOriginalStatusCode());
                        map.put("originalLength", result.getOriginalResponseLength());
                        map.put("worstStatus", result.getWorstStatus().name());

                        if (result.getUnauthenticatedStatus() != null) {
                            Map<String, String> unauth = new HashMap<>();
                            unauth.put("status", result.getUnauthenticatedStatus().name());
                            if (result.getUnauthenticatedMessage() != null
                                    && result.getUnauthenticatedMessage().getResponseHeader() != null) {
                                unauth.put(
                                        "statusCode",
                                        String.valueOf(
                                                result.getUnauthenticatedMessage()
                                                        .getResponseHeader()
                                                        .getStatusCode()));
                            }
                            if (result.getUnauthenticatedMessage() != null
                                    && result.getUnauthenticatedMessage().getResponseBody() != null) {
                                unauth.put(
                                        "responseLength",
                                        String.valueOf(
                                                result.getUnauthenticatedMessage()
                                                        .getResponseBody()
                                                        .length()));
                            }
                            map.put("unauthenticated", unauth);
                        }

                        List<Map<String, String>> userResults = new ArrayList<>();
                        for (Map.Entry<String, AuthorizationResult.UserTestResult> entry :
                                result.getUserResults().entrySet()) {
                            Map<String, String> userResult = new HashMap<>();
                            userResult.put("name", entry.getKey());
                            userResult.put("status", entry.getValue().getStatus().name());
                            userResult.put(
                                    "statusCode",
                                    String.valueOf(entry.getValue().getStatusCode()));
                            userResult.put(
                                    "responseLength",
                                    String.valueOf(entry.getValue().getResponseLength()));
                            userResults.add(userResult);
                        }
                        map.put("userResults", userResults);

                        list.addItem(new ApiResponseSet<>("result", map));
                    }
                    return list;
                }

            case VIEW_OPTIONS:
                {
                    Map<String, String> opts = new HashMap<>();
                    opts.put("skipNoContent", String.valueOf(extension.getOptions().isSkipNoContent()));
                    opts.put("ignore304", String.valueOf(extension.getOptions().isSkipNoContent()));
                    opts.put(
                            "testUnauthenticated",
                            String.valueOf(extension.getOptions().isTestUnauthenticated()));
                    opts.put("useAndLogic", String.valueOf(extension.getOptions().isUseAndLogic()));
                    opts.put(
                            "testRequester",
                            String.valueOf(extension.getOptions().isTestRequester()));
                    opts.put("onlyInScope", String.valueOf(extension.getOptions().isOnlyInScope()));
                    opts.put(
                            "safeMethodsOnly",
                            String.valueOf(extension.getOptions().isSafeMethodsOnly()));
                    opts.put(
                            "excludeLogoutPaths",
                            String.valueOf(extension.getOptions().isExcludeLogoutPaths()));
                    opts.put(
                            "fullTestDelayMs",
                            String.valueOf(extension.getOptions().getFullTestDelayMs()));
                    opts.put(
                            "replaceDynamicTokens",
                            String.valueOf(extension.getOptions().isReplaceDynamicTokens()));
                    opts.put("enableAlerts", String.valueOf(extension.getOptions().isEnableAlerts()));
                    opts.put(
                            "deduplicateRequests",
                            String.valueOf(extension.getOptions().isDeduplicateRequests()));
                    opts.put(
                            "deduplicationWindowMs",
                            String.valueOf(extension.getOptions().getDeduplicationWindowMs()));
                    opts.put(
                            "deduplicationIncludeBody",
                            String.valueOf(extension.getOptions().isDeduplicationIncludeBody()));
                    opts.put(
                            "bodySimilarityThreshold",
                            String.valueOf(extension.getOptions().getBodySimilarityThreshold()));
                    opts.put(
                            "bodyStripRegexes",
                            extension.getOptions().getBodyStripRegexes());
                    opts.put(
                            "maxMessageSizeMb",
                            String.valueOf(extension.getOptions().getMaxMessageSizeMb()));
                    opts.put("maxResults", String.valueOf(extension.getOptions().getMaxResults()));
                    opts.put(
                            "authHeadersToStrip",
                            String.join(",", extension.getOptions().getAuthHeadersToStrip()));
                    opts.put(
                            "authHeaderRegexToStrip",
                            String.join(",", extension.getOptions().getAuthHeaderRegexToStrip()));
                    opts.put(
                            "excludeExtensions",
                            String.join(",", extension.getOptions().getExcludeExtensions()));
                    opts.put(
                            "unauthDetectorRules",
                            rulesToJson(extension.getOptions().getUnauthDetectorRules()).toString());
                    opts.put(
                            "interceptionFilterRules",
                            filterRulesToJson(extension.getOptions().getInterceptionFilterRules())
                                    .toString());
                    return new ApiResponseSet<>("options", opts);
                }

            default:
                throw new ApiException(ApiException.Type.BAD_VIEW);
        }
    }

    private static JSONArray rulesToJson(List<EnforcementDetectorRule> rules) {
        JSONArray arr = new JSONArray();
        for (EnforcementDetectorRule rule : rules) {
            JSONObject obj = new JSONObject();
            obj.put("type", rule.getType().name());
            obj.put("pattern", rule.getPattern());
            obj.put("enabled", rule.isEnabled());
            obj.put("regexCaseSensitive", rule.isRegexCaseSensitive());
            arr.add(obj);
        }
        return arr;
    }

    private static JSONArray filterRulesToJson(List<InterceptionFilterRule> rules) {
        JSONArray arr = new JSONArray();
        for (InterceptionFilterRule rule : rules) {
            JSONObject obj = new JSONObject();
            obj.put("type", rule.getType().name());
            obj.put("pattern", rule.getPattern());
            obj.put("enabled", rule.isEnabled());
            arr.add(obj);
        }
        return arr;
    }

    /**
     * Parses a header string in format "Name: Value\nName: Value" into credential headers.
     *
     * @return null if successful, or an error message if parsing failed
     */
    private String parseHeaders(AuthCredentials creds, String headersStr) {
        if (headersStr == null || headersStr.trim().isEmpty()) {
            return null;
        }
        String[] lines = headersStr.split("\\\\n|\\r?\\n");
        for (String line : lines) {
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }
            int colonIdx = line.indexOf(':');
            if (colonIdx <= 0) {
                return "Invalid header format: " + line;
            }
            String name = line.substring(0, colonIdx).trim();
            String value = line.substring(colonIdx + 1).trim();

            if (name.isEmpty()) {
                return "Empty header name in: " + line;
            }

            if (!AuthCredentials.isValidHeaderName(name)) {
                return "Invalid header name: " + name;
            }

            creds.addHeader(name, value);
        }
        return null;
    }

    private static List<String> parseListParam(String value) {
        List<String> items = new ArrayList<>();
        if (value == null || value.trim().isEmpty()) {
            return items;
        }
        for (String part : value.split("[,\\r\\n]")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                items.add(trimmed);
            }
        }
        return items;
    }

    private static String requireString(JSONObject params, String key) throws ApiException {
        if (!params.has(key)) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, key);
        }
        String value = params.optString(key, "").trim();
        if (value.isEmpty()) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, key);
        }
        return value;
    }

    private static int getIntParam(JSONObject params, String key) throws ApiException {
        if (!params.has(key)) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, key);
        }
        try {
            return Integer.parseInt(params.optString(key, "").trim());
        } catch (NumberFormatException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, key);
        }
    }

    /** Gets a boolean parameter from JSON params, accepting "true"/"false" strings or booleans. */
    private static boolean getBooleanParam(JSONObject params, String key) throws ApiException {
        if (!params.has(key)) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, key);
        }
        Object val = params.get(key);
        if (val instanceof Boolean) {
            return (Boolean) val;
        }
        String strVal = params.optString(key, "");
        if ("true".equalsIgnoreCase(strVal)) {
            return true;
        }
        if ("false".equalsIgnoreCase(strVal)) {
            return false;
        }
        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, key);
    }
}
