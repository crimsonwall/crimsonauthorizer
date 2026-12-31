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

import java.util.List;
import java.util.regex.Pattern;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;

/** Compares original and test responses and produces explainable enforcement outcomes. */
public class EnforcementDetector {

    /** Reason for equal content that looks like a login page or a challenge page. */
    public static final String SAME_BLOCK_PAGE = "SAME_CONTENT_LOOKS_LIKE_BLOCK_PAGE";

    /** A link or form that ends the session. The word alone is not sufficient. */
    private static final Pattern SIGN_OUT_LINK =
            Pattern.compile(
                    "(?:href|action)\\s*=\\s*[\"']?[^\"'>\\s]*(?:log|sign)[-_]?(?:out|off)",
                    Pattern.CASE_INSENSITIVE);

    public static EnforcementStatus detect(
            HttpMessage original,
            HttpMessage test,
            List<EnforcementDetectorRule> rules,
            boolean useAndLogic) {
        return evaluate(original, test, rules, useAndLogic, 100, null).getStatus();
    }

    public static EnforcementStatus detect(
            HttpMessage original,
            HttpMessage test,
            List<EnforcementDetectorRule> rules,
            boolean useAndLogic,
            int similarityThreshold,
            List<Pattern> stripRegexes) {
        return evaluate(original, test, rules, useAndLogic, similarityThreshold, stripRegexes)
                .getStatus();
    }

    public static DetectionOutcome evaluate(
            HttpMessage original,
            HttpMessage test,
            List<EnforcementDetectorRule> rules,
            boolean useAndLogic,
            int similarityThreshold,
            List<Pattern> stripRegexes) {

        if (original == null
                || test == null
                || original.getResponseHeader() == null
                || test.getResponseHeader() == null) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.UNKNOWN,
                    "NETWORK_ERROR");
        }

        int origStatus = original.getResponseHeader().getStatusCode();
        int testStatus = test.getResponseHeader().getStatusCode();
        if (origStatus <= 0 || testStatus <= 0) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.UNKNOWN,
                    "NETWORK_ERROR");
        }

        ResponseClassifier.ResponseClass origClass = classify(original);
        ResponseClassifier.ResponseClass testClass = classify(test);
        // Equal content that looks like a block page can be protected content. Do not decide
        // here. The caller can compare it with the unauthenticated replay.
        if (isSameContent(original, test, origStatus, testStatus)
                && (origClass == ResponseClassifier.ResponseClass.WAF_CHALLENGE
                        || (origClass == ResponseClassifier.ResponseClass.LOGIN_PAGE
                                && hasSignOutText(original)))) {
            if (rules != null && !rules.isEmpty() && evaluateRules(test, rules, useAndLogic)) {
                return outcome(
                        EnforcementStatus.ENFORCED,
                        DetectionOutcome.Confidence.HIGH,
                        "DETECTOR_RULE_MATCH");
            }
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.LOW,
                    SAME_BLOCK_PAGE);
        }
        if (origClass == ResponseClassifier.ResponseClass.NETWORK_ERROR
                || origClass == ResponseClassifier.ResponseClass.SERVER_ERROR
                || origClass == ResponseClassifier.ResponseClass.RATE_LIMITED
                || origClass == ResponseClassifier.ResponseClass.WAF_CHALLENGE
                || origClass == ResponseClassifier.ResponseClass.LOGIN_PAGE
                || origClass == ResponseClassifier.ResponseClass.AUTH_REQUIRED
                || origClass == ResponseClassifier.ResponseClass.DENIED
                || origClass == ResponseClassifier.ResponseClass.NOT_FOUND) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.UNKNOWN,
                    "BASELINE_INVALID:" + origClass.name());
        }

        if (testClass == ResponseClassifier.ResponseClass.NETWORK_ERROR
                || testClass == ResponseClassifier.ResponseClass.SERVER_ERROR
                || testClass == ResponseClassifier.ResponseClass.RATE_LIMITED
                || testClass == ResponseClassifier.ResponseClass.WAF_CHALLENGE) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    testClass == ResponseClassifier.ResponseClass.SERVER_ERROR
                            ? DetectionOutcome.Confidence.LOW
                            : DetectionOutcome.Confidence.UNKNOWN,
                    "CONFOUNDER:" + testClass.name());
        }

        // A 304 has no content, so it cannot show what a user can read.
        if (origStatus == 304 || testStatus == 304) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.UNKNOWN,
                    origStatus == 304 ? "BASELINE_INVALID:NOT_MODIFIED" : "CONFOUNDER:NOT_MODIFIED");
        }

        if (testClass == ResponseClassifier.ResponseClass.AUTH_REQUIRED
                || testClass == ResponseClassifier.ResponseClass.DENIED
                || testClass == ResponseClassifier.ResponseClass.NOT_FOUND
                || testClass == ResponseClassifier.ResponseClass.LOGIN_PAGE) {
            if (origStatus < 400 || origClass != testClass) {
                return outcome(
                        EnforcementStatus.ENFORCED,
                        DetectionOutcome.Confidence.HIGH,
                        "DENIAL:" + testClass.name());
            }
        }

        if (origStatus != testStatus) {
            return outcome(
                    EnforcementStatus.ENFORCED,
                    testClass == ResponseClassifier.ResponseClass.REDIRECT
                            || testStatus >= 400
                            ? DetectionOutcome.Confidence.HIGH
                            : DetectionOutcome.Confidence.MEDIUM,
                    "STATUS_DIFF:" + origStatus + "->" + testStatus);
        }

        if (rules != null && !rules.isEmpty() && evaluateRules(test, rules, useAndLogic)) {
            return outcome(
                    EnforcementStatus.ENFORCED,
                    DetectionOutcome.Confidence.HIGH,
                    "DETECTOR_RULE_MATCH");
        }

        if (origStatus == 204) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.LOW,
                    "NO_CONTENT");
        }

        if (origStatus >= 300 && origStatus < 400) {
            String origLocation = original.getResponseHeader().getHeader("Location");
            String testLocation = test.getResponseHeader().getHeader("Location");
            if (origLocation != null && testLocation != null && !origLocation.equals(testLocation)) {
                return outcome(
                        EnforcementStatus.ENFORCED,
                        DetectionOutcome.Confidence.HIGH,
                        "LOCATION_DIFF");
            }
        }

        String origBody = original.getResponseBody() != null ? original.getResponseBody().toString() : "";
        String testBody = test.getResponseBody() != null ? test.getResponseBody().toString() : "";
        if (stripRegexes != null && !stripRegexes.isEmpty()) {
            origBody = stripBodyContent(origBody, stripRegexes);
            testBody = stripBodyContent(testBody, stripRegexes);
        }

        boolean bodiesEqual;
        String reason = "BODY_DIFF";
        int thresholdValue = Math.max(0, Math.min(100, similarityThreshold));
        if (origBody.equals(testBody)) {
            bodiesEqual = true;
            reason = "BODY_EQUAL";
        } else if (jsonStructurallyEqual(origBody, testBody)) {
            bodiesEqual = true;
            reason = "JSON_STRUCTURAL_EQUAL";
        } else if (thresholdValue < 100) {
            double similarity = SimilarityCalculator.calculateSimilarity(origBody, testBody);
            bodiesEqual = similarity >= (thresholdValue / 100.0);
            if (bodiesEqual) {
                reason = "FUZZY_BODY_MATCH";
            }
        } else {
            bodiesEqual = false;
        }

        if (!bodiesEqual) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.MEDIUM,
                    reason);
        }

        if (origBody.isEmpty() && testBody.isEmpty()) {
            return outcome(
                    EnforcementStatus.UNDETERMINED,
                    DetectionOutcome.Confidence.LOW,
                    "EMPTY_BODY");
        }
        if (origStatus >= 400) {
            return outcome(
                    EnforcementStatus.ENFORCED,
                    DetectionOutcome.Confidence.MEDIUM,
                    "SAME_ERROR:" + reason);
        }
        return outcome(
                EnforcementStatus.BYPASSED,
                DetectionOutcome.Confidence.HIGH,
                reason);
    }

    private static boolean isSameContent(
            HttpMessage original, HttpMessage test, int origStatus, int testStatus) {
        return origStatus == testStatus
                && origStatus >= 200
                && origStatus < 300
                && original.getResponseBody() != null
                && test.getResponseBody() != null
                && original.getResponseBody().toString().equals(test.getResponseBody().toString());
    }

    // A 2xx page with a sign-out link is content of a signed-in user. A password field or the
    // word "captcha" on it does not make it a login page or a challenge page.
    static ResponseClassifier.ResponseClass classify(HttpMessage msg) {
        ResponseClassifier.ResponseClass result = ResponseClassifier.classify(msg);
        int status = msg.getResponseHeader().getStatusCode();
        if (status >= 200
                && status < 300
                && (result == ResponseClassifier.ResponseClass.LOGIN_PAGE
                        || result == ResponseClassifier.ResponseClass.WAF_CHALLENGE)
                && SIGN_OUT_LINK.matcher(msg.getResponseBody().toString()).find()) {
            return ResponseClassifier.ResponseClass.SUCCESS;
        }
        return result;
    }

    // A page with a sign-out link belongs to a signed-in user. It is not a login page.
    private static boolean hasSignOutText(HttpMessage msg) {
        String body = msg.getResponseBody().toString().toLowerCase(java.util.Locale.ROOT);
        return body.contains("logout")
                || body.contains("log out")
                || body.contains("sign out")
                || body.contains("signout");
    }

    private static DetectionOutcome outcome(
            EnforcementStatus status, DetectionOutcome.Confidence confidence, String reason) {
        return new DetectionOutcome(status, confidence, reason);
    }

    private static boolean jsonStructurallyEqual(String a, String b) {
        String ta = a != null ? a.trim() : "";
        String tb = b != null ? b.trim() : "";
        if (!((ta.startsWith("{") && tb.startsWith("{")) || (ta.startsWith("[") && tb.startsWith("[")))) {
            return false;
        }
        try {
            if (ta.startsWith("{")) {
                return jsonObjectsEqual(JSONObject.fromObject(ta), JSONObject.fromObject(tb));
            }
            return jsonArraysEqual(JSONArray.fromObject(ta), JSONArray.fromObject(tb));
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean jsonObjectsEqual(JSONObject a, JSONObject b) {
        if (a.keySet().size() != b.keySet().size()) {
            return false;
        }
        for (Object keyObj : a.keySet()) {
            String key = String.valueOf(keyObj);
            if (!b.has(key)) {
                return false;
            }
            if (!jsonValuesEqual(a.get(key), b.get(key))) {
                return false;
            }
        }
        return true;
    }

    private static boolean jsonArraysEqual(JSONArray a, JSONArray b) {
        if (a.size() != b.size()) {
            return false;
        }
        for (int i = 0; i < a.size(); i++) {
            if (!jsonValuesEqual(a.get(i), b.get(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean jsonValuesEqual(Object a, Object b) {
        if (a instanceof JSONObject && b instanceof JSONObject) {
            return jsonObjectsEqual((JSONObject) a, (JSONObject) b);
        }
        if (a instanceof JSONArray && b instanceof JSONArray) {
            return jsonArraysEqual((JSONArray) a, (JSONArray) b);
        }
        return String.valueOf(a).equals(String.valueOf(b));
    }

    private static String stripBodyContent(String body, List<Pattern> patterns) {
        if (body == null || body.isEmpty()) {
            return body;
        }
        String result = body;
        for (Pattern pattern : patterns) {
            if (pattern != null) {
                try {
                    result = pattern.matcher(result).replaceAll("");
                } catch (RuntimeException ignored) {
                }
            }
        }
        return result;
    }

    private static boolean evaluateRules(
            HttpMessage test, List<EnforcementDetectorRule> rules, boolean useAndLogic) {
        boolean hasEnabledRules = false;
        for (EnforcementDetectorRule rule : rules) {
            if (rule == null || !rule.isEnabled()) {
                continue;
            }
            hasEnabledRules = true;
            boolean matched = evaluateSingleRule(test, rule);
            if (useAndLogic) {
                if (!matched) {
                    return false;
                }
            } else if (matched) {
                return true;
            }
        }
        return hasEnabledRules && useAndLogic;
    }

    private static boolean evaluateSingleRule(HttpMessage msg, EnforcementDetectorRule rule) {
        String testContent;
        switch (rule.getType()) {
            case STATUS_CODE_EQUALS:
            case STATUS_CODE_NOT_EQUALS:
                testContent = String.valueOf(msg.getResponseHeader().getStatusCode());
                break;
            case HEADERS_CONTAIN:
            case HEADERS_NOT_CONTAIN:
            case HEADERS_REGEX:
            case HEADERS_NOT_REGEX:
                testContent = msg.getResponseHeader().getHeadersAsString();
                break;
            case BODY_CONTAINS:
            case BODY_NOT_CONTAINS:
            case BODY_REGEX:
            case BODY_NOT_REGEX:
                testContent = msg.getResponseBody() != null ? msg.getResponseBody().toString() : "";
                break;
            case FULL_RESPONSE_CONTAINS:
            case FULL_RESPONSE_NOT_CONTAINS:
            case FULL_RESPONSE_REGEX:
            case FULL_RESPONSE_NOT_REGEX:
                testContent = msg.getResponseHeader().getHeadersAsString()
                        + "\n"
                        + (msg.getResponseBody() != null ? msg.getResponseBody().toString() : "");
                break;
            case RESPONSE_LENGTH_EQUALS:
            case RESPONSE_LENGTH_NOT_EQUALS:
                testContent = String.valueOf(
                        msg.getResponseBody() != null ? msg.getResponseBody().length() : 0);
                break;
            default:
                return false;
        }
        String pattern = rule.getPattern();
        switch (rule.getType()) {
            case STATUS_CODE_EQUALS:
                try {
                    return Integer.parseInt(pattern.trim()) == Integer.parseInt(testContent);
                } catch (NumberFormatException e) {
                    return false;
                }
            case STATUS_CODE_NOT_EQUALS:
                try {
                    return Integer.parseInt(pattern.trim()) != Integer.parseInt(testContent);
                } catch (NumberFormatException e) {
                    return false;
                }
            case HEADERS_CONTAIN:
            case BODY_CONTAINS:
            case FULL_RESPONSE_CONTAINS:
                return testContent.contains(pattern);
            case HEADERS_NOT_CONTAIN:
            case BODY_NOT_CONTAINS:
            case FULL_RESPONSE_NOT_CONTAINS:
                return !testContent.contains(pattern);
            case HEADERS_REGEX:
            case BODY_REGEX:
            case FULL_RESPONSE_REGEX: {
                Pattern p = rule.getCompiledRegex();
                return p != null && p.matcher(testContent).find();
            }
            case HEADERS_NOT_REGEX:
            case BODY_NOT_REGEX:
            case FULL_RESPONSE_NOT_REGEX: {
                Pattern p = rule.getCompiledRegex();
                return p != null && !p.matcher(testContent).find();
            }
            case RESPONSE_LENGTH_EQUALS:
                try {
                    return Integer.parseInt(pattern.trim()) == Integer.parseInt(testContent);
                } catch (NumberFormatException e) {
                    return false;
                }
            case RESPONSE_LENGTH_NOT_EQUALS:
                try {
                    return Integer.parseInt(pattern.trim()) != Integer.parseInt(testContent);
                } catch (NumberFormatException e) {
                    return false;
                }
            default:
                return false;
        }
    }
}
