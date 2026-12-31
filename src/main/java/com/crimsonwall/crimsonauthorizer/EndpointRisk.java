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

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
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

    // Verbs that name a destructive action.
    private static final String[] ACTION_VERBS = {"delete", "remove", "destroy", "revoke"};

    // These forms describe data. They do not ask for an action.
    private static final Set<String> PAST_FORMS =
            Set.of("deleted", "removed", "destroyed", "revoked");

    // Splits a name into words at camelCase, digits and punctuation.
    private static final Pattern WORD_BREAK =
            Pattern.compile("(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|[^a-zA-Z]+");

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
        String target = url != null ? url : "";
        // Use only the path and query, so that a host name cannot match a word.
        int scheme = target.indexOf("://");
        if (scheme >= 0) {
            int slash = target.indexOf('/', scheme + 3);
            target = slash < 0 ? "/" : target.substring(slash);
        }
        String lower = target.toLowerCase(Locale.ROOT);
        int cut = lower.indexOf('?');
        String path = cut < 0 ? lower : lower.substring(0, cut);
        String query = cut < 0 ? "" : lower.substring(cut);
        boolean safe = "GET".equals(m) || "HEAD".equals(m) || "OPTIONS".equals(m);
        // These change state with any method.
        if (ENDS_SESSION.matcher(path).find()
                || hasActionWord(target)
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

    // True when a path segment, parameter name or parameter value holds a destructive verb.
    // The original case is necessary to find camelCase words.
    private static boolean hasActionWord(String pathAndQuery) {
        for (String word : WORD_BREAK.split(decode(pathAndQuery))) {
            String lower = word.toLowerCase(Locale.ROOT);
            if (PAST_FORMS.contains(lower)) {
                continue;
            }
            for (String verb : ACTION_VERBS) {
                if (lower.startsWith(verb)) {
                    return true;
                }
            }
        }
        return false;
    }

    // Decodes percent escapes. Keeps the text when an escape is not valid.
    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }

    public static boolean isReadOnly(String method, String url) {
        Risk risk = classify(method, url);
        return risk == Risk.READ || risk == Risk.AUTH;
    }
}
