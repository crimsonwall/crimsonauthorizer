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

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Compares two result runs to report new, fixed, regressed and still-open endpoints. */
public final class RunComparisonService {

    public static class Summary {
        public int newFindings;
        public int fixed;
        public int regressed;
        public int stillOpen;
        public int currentEnforced;
        public int totalCurrent;

        public String describe() {
            return "New: " + newFindings
                    + ", Regressed: " + regressed
                    + ", Still open: " + stillOpen
                    + ", Fixed: " + fixed
                    + ", Enforced now: " + currentEnforced
                    + " / " + totalCurrent;
        }
    }

    private RunComparisonService() {}

    public static Summary compare(List<AuthorizationResult> previous, List<AuthorizationResult> current) {
        Summary summary = new Summary();
        Map<String, EnforcementStatus> prevMap = new HashMap<>();
        if (previous != null) {
            for (AuthorizationResult r : previous) {
                prevMap.put(key(r), r.getWorstStatus());
            }
        }
        Set<String> seen = new HashSet<>();
        if (current != null) {
            summary.totalCurrent = current.size();
            for (AuthorizationResult r : current) {
                String key = key(r);
                seen.add(key);
                EnforcementStatus cur = r.getWorstStatus();
                if (cur == EnforcementStatus.ENFORCED) summary.currentEnforced++;
                EnforcementStatus prev = prevMap.get(key);
                if (prev == null) {
                    summary.newFindings++;
                    if (cur == EnforcementStatus.BYPASSED) summary.stillOpen++;
                } else if (prev == EnforcementStatus.BYPASSED && cur != EnforcementStatus.BYPASSED) {
                    summary.fixed++;
                } else if (prev != EnforcementStatus.BYPASSED && cur == EnforcementStatus.BYPASSED) {
                    summary.regressed++;
                } else if (cur == EnforcementStatus.BYPASSED) {
                    summary.stillOpen++;
                }
            }
        }
        for (Map.Entry<String, EnforcementStatus> e : prevMap.entrySet()) {
            if (!seen.contains(e.getKey()) && e.getValue() == EnforcementStatus.BYPASSED) {
                summary.fixed++;
            }
        }
        return summary;
    }

    private static String key(AuthorizationResult r) {
        return r.getMethod() + " " + EndpointUtils.normalizePath(r.getUrl());
    }
}
