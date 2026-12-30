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

import java.util.Locale;
import java.util.regex.Pattern;

/** Coarse endpoint risk classification used to keep automated testing safe by default. */
public final class EndpointRisk {

    public enum Risk {
        READ,
        AUTH,
        MUTATING,
        DESTRUCTIVE
    }

    private static final Pattern ENDS_SESSION =
            Pattern.compile("logout|signout|sign-out|log-off");

    // A whole path segment that names a destructive action.
    private static final Pattern ACTION_SEGMENT =
            Pattern.compile("/(?:delete|remove|destroy|revoke)(?:[/.;]|$)");

    private static final Pattern ACTION_PARAMETER =
            Pattern.compile("=(?:delete|remove|destroy|revoke)(?:&|$)");

    // Words that matter only when the method can change state.
    private static final Pattern RISK_WORD =
            Pattern.compile(
                    "delete|remove|destroy|revoke|password-reset|forgot-password|reset-password"
                            + "|billing|refund|checkout|payment|transfer");

    private EndpointRisk() {
        // Utility class
    }

    public static Risk classify(String method, String url) {
        String m = method != null ? method.toUpperCase(Locale.ROOT) : "GET";
        String lower = url != null ? url.toLowerCase(Locale.ROOT) : "";
        // Use only the path and query, so that a host name cannot match a word.
        int scheme = lower.indexOf("://");
        if (scheme >= 0) {
            int slash = lower.indexOf('/', scheme + 3);
            lower = slash < 0 ? "/" : lower.substring(slash);
        }
        int cut = lower.indexOf('?');
        String path = cut < 0 ? lower : lower.substring(0, cut);
        String query = cut < 0 ? "" : lower.substring(cut);
        boolean safe = "GET".equals(m) || "HEAD".equals(m) || "OPTIONS".equals(m);
        // These change state with any method.
        if (ENDS_SESSION.matcher(path).find()
                || ACTION_SEGMENT.matcher(path).find()
                || ACTION_PARAMETER.matcher(query).find()
                || "DELETE".equals(m)
                || (!safe && RISK_WORD.matcher(path).find())) {
            return Risk.DESTRUCTIVE;
        }
        if (lower.contains("login")
                || lower.contains("signin")
                || lower.contains("sign-in")
                || lower.contains("oauth")
                || lower.contains("token")
                || lower.contains("/auth/")) {
            return Risk.AUTH;
        }
        if ("POST".equals(m) || "PUT".equals(m) || "PATCH".equals(m)) {
            return Risk.MUTATING;
        }
        return Risk.READ;
    }

    public static boolean isReadOnly(String method, String url) {
        Risk risk = classify(method, url);
        return risk == Risk.READ || risk == Risk.AUTH;
    }
}
