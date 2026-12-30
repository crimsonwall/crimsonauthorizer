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

/** Applies expected-access matrix rules to enrich results with policy violation reasons. */
public final class AccessMatrixEvaluator {

    private AccessMatrixEvaluator() {}

    public static void apply(AuthorizationResult result, List<AccessMatrixRule> rules) {
        if (result == null || rules == null || rules.isEmpty()) {
            return;
        }
        String endpoint = EndpointUtils.normalizePath(result.getUrl());
        if (result.getUnauthenticatedStatus() != null) {
            AccessMatrixRule.Expectation expected = findExpectation(rules, "unauthenticated", result.getMethod(), endpoint);
            if (expected == AccessMatrixRule.Expectation.DENY
                    && result.getUnauthenticatedStatus() == EnforcementStatus.BYPASSED) {
                result.setUnauthenticatedConfidence(DetectionOutcome.Confidence.HIGH);
                result.setUnauthenticatedReasons(append(result.getUnauthenticatedReasons(), "POLICY_VIOLATION:unauthenticated"));
            } else if (expected == AccessMatrixRule.Expectation.ALLOW
                    && result.getUnauthenticatedStatus() == EnforcementStatus.BYPASSED) {
                // The policy permits this access, so it is not a bypass.
                result.setUnauthenticatedStatus(EnforcementStatus.ENFORCED);
                result.setUnauthenticatedReasons(append(result.getUnauthenticatedReasons(), "POLICY_EXPECTED_ALLOW:unauthenticated"));
            } else if (expected == AccessMatrixRule.Expectation.ALLOW
                    && result.getUnauthenticatedStatus() == EnforcementStatus.ENFORCED) {
                result.setUnauthenticatedReasons(append(result.getUnauthenticatedReasons(), "POLICY_EXPECTED_ALLOW:unauthenticated"));
            }
        }
        for (AuthorizationResult.UserTestResult ur : result.getUserResults().values()) {
            AccessMatrixRule.Expectation expected = findExpectation(rules, ur.getUserName(), result.getMethod(), endpoint);
            if (expected == AccessMatrixRule.Expectation.DENY && ur.getStatus() == EnforcementStatus.BYPASSED) {
                ur.setConfidence(DetectionOutcome.Confidence.HIGH);
                ur.setReasonCodes(append(ur.getReasonCodes(), "POLICY_VIOLATION:" + ur.getUserName()));
            } else if (expected == AccessMatrixRule.Expectation.ALLOW
                    && ur.getStatus() == EnforcementStatus.BYPASSED) {
                ur.setStatus(EnforcementStatus.ENFORCED);
                ur.setReasonCodes(append(ur.getReasonCodes(), "POLICY_EXPECTED_ALLOW:" + ur.getUserName()));
            } else if (expected == AccessMatrixRule.Expectation.ALLOW
                    && (ur.getStatus() == EnforcementStatus.ENFORCED
                            || ur.getStatus() == EnforcementStatus.INVALID_SESSION)) {
                ur.setReasonCodes(append(ur.getReasonCodes(), "POLICY_EXPECTED_ALLOW:" + ur.getUserName()));
            }
        }
    }

    public static AccessMatrixRule.Expectation findExpectation(
            List<AccessMatrixRule> rules, String role, String method, String endpoint) {
        for (AccessMatrixRule rule : rules) {
            if (roleMatches(rule.getRole(), role)
                    && methodMatches(rule.getMethod(), method)
                    && patternMatches(rule.getEndpointPattern(), endpoint)) {
                return rule.getExpectation();
            }
        }
        return null;
    }

    private static boolean roleMatches(String pattern, String role) {
        return "*".equals(pattern) || (role != null && pattern.equalsIgnoreCase(role));
    }

    private static boolean methodMatches(String pattern, String method) {
        return "*".equals(pattern) || (method != null && pattern.equalsIgnoreCase(method));
    }

    private static boolean patternMatches(String glob, String endpoint) {
        if ("*".equals(glob)) {
            return true;
        }
        StringBuilder regex = new StringBuilder("^");
        String[] parts = glob.split("\\*", -1);
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) regex.append(".*");
            regex.append(Pattern.quote(parts[i]));
        }
        regex.append("$");
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE).matcher(endpoint).matches();
    }

    private static String append(String existing, String adding) {
        if (existing == null || existing.isEmpty()) {
            return adding;
        }
        return existing + "," + adding;
    }
}
