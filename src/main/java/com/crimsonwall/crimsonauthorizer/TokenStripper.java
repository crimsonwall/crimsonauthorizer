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

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Removes dynamic tokens from HTTP response bodies to improve comparison accuracy.
 *
 * <p>Strips common dynamic values like CSRF tokens, timestamps, UUIDs, and session IDs
 * that cause exact body comparison to fail even when responses are semantically identical.
 */
public final class TokenStripper {

    private TokenStripper() {
        // Utility class
    }

    /** Default patterns for common dynamic tokens. */
    private static final List<Pattern> DEFAULT_PATTERNS = createDefaultPatterns();

    /**
     * A request or trace identifier with a generated value: a UUID, or 16 or more characters
     * with letters and digits. A number or a short value can be the key of a record, so it stays.
     */
    private static final Pattern REQUEST_ID_PATTERN =
            Pattern.compile(
                    "\"(?:request|trace|correlation|span)[_-]?id\"\\s*:\\s*\""
                            + "(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                            + "|(?=[^\"]*[0-9])(?=[^\"]*[a-z])[a-z0-9_.:;=-]{16,})\"",
                    Pattern.CASE_INSENSITIVE);

    /** Creates the default list of token stripping patterns. */
    private static List<Pattern> createDefaultPatterns() {
        List<Pattern> patterns = new ArrayList<>();

        // CSRF tokens (common patterns)
        patterns.add(Pattern.compile("\"csrf[_-]?token\"\\s*:\\s*\"[^\"]+\"", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("\"authenticity_token\"\\s*:\\s*\"[^\"]+\"", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("name=\"csrf[_-]?token\"\\s*value=\"[^\"]+\"", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("name=\"authenticity_token\"\\s*value=\"[^\"]+\"", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("<input[^>]*csrf[^>]*>", Pattern.CASE_INSENSITIVE));

        // UUIDs/GUIDs (standard format)
        patterns.add(Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", Pattern.CASE_INSENSITIVE));

        // Session IDs (long hexadecimal strings)
        patterns.add(Pattern.compile("\"session[id]?\"\\s*:\\s*\"[a-f0-9]{32,}\"", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("session[id]?=[a-f0-9]{32,}", Pattern.CASE_INSENSITIVE));

        // Timestamps (ISO8601 and Unix timestamps)
        patterns.add(Pattern.compile("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?Z?"));
        patterns.add(Pattern.compile("\"timestamp\"\\s*:\\s*\\d+", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("\"time\"\\s*:\\s*\\d+", Pattern.CASE_INSENSITIVE));

        // Nonces (random strings used for replay protection)
        patterns.add(Pattern.compile("\"nonce\"\\s*:\\s*\"[^\"]+\"", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("name=\"nonce\"\\s*value=\"[^\"]+\"", Pattern.CASE_INSENSITIVE));

        // State parameters (common in OAuth/OIDC)
        patterns.add(Pattern.compile("\"state\"\\s*:\\s*\"[^\"]{16,}\"", Pattern.CASE_INSENSITIVE));
        patterns.add(Pattern.compile("state=[a-zA-Z0-9]{16,}"));

        return patterns;
    }

    /**
     * Returns the default list of token stripping patterns.
     */
    public static List<Pattern> getDefaultPatterns() {
        return new ArrayList<>(DEFAULT_PATTERNS);
    }

    /**
     * Patterns for response comparison. Identifiers and times are data that differs between users,
     * so they stay. A removal would make different records look equal.
     */
    public static List<Pattern> getComparisonPatterns() {
        List<Pattern> patterns = getDefaultPatterns();
        patterns.removeIf(
                p ->
                        p.pattern().startsWith("[0-9a-f]{8}-")
                                || p.pattern().startsWith("\\d{4}-")
                                || p.pattern().startsWith("\"time\""));
        // These keys change on each response. They do not identify a record.
        patterns.add(REQUEST_ID_PATTERN);
        return patterns;
    }

    /**
     * Strips dynamic tokens from content using the provided patterns.
     *
     * @param content The content to strip
     * @param patterns List of regex patterns to apply
     * @return Content with all matching patterns replaced with empty strings
     */
    public static String stripTokens(String content, List<Pattern> patterns) {
        if (content == null || content.isEmpty()) {
            return content;
        }

        if (patterns == null || patterns.isEmpty()) {
            return content;
        }

        String result = content;
        for (Pattern pattern : patterns) {
            if (pattern != null) {
                result = pattern.matcher(result).replaceAll("");
            }
        }

        return result;
    }

    /**
     * Strips dynamic tokens using default patterns.
     *
     * @param content The content to strip
     * @return Content with default tokens removed
     */
    public static String stripTokens(String content) {
        return stripTokens(content, DEFAULT_PATTERNS);
    }
}
