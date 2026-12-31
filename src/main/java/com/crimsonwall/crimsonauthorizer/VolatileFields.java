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

import java.util.Iterator;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import net.sf.json.JSON;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import net.sf.json.JSONSerializer;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Finds the parts of a response that change between two equal requests of the same user. It
 * removes these parts before the comparison with a replay.
 */
final class VolatileFields {

    private static final String MASK = "CW-volatile";

    /**
     * A value that a server generates: a UUID, a date or time, a duration, a number with 10 or
     * more digits, or a token of 8 or more characters with letters and digits.
     */
    private static final Pattern GENERATED =
            Pattern.compile(
                    "(?<![A-Za-z0-9_-])(?:"
                            + "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                            + "|\\d{4}-\\d{2}-\\d{2}(?:[T ]\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d+)?)?(?:Z|[+-]\\d{2}:?\\d{2})?)?"
                            + "|\\d{1,2}:\\d{2}(?::\\d{2}(?:\\.\\d+)?)?"
                            + "|\\d+(?:\\.\\d+)? ?ms"
                            + "|\\d{10,}"
                            + "|(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{8,}"
                            + ")(?![A-Za-z0-9_-])");

    /** Splits a field name into words at camelCase, digits and punctuation. */
    private static final Pattern WORD_BREAK =
            Pattern.compile("(?<=[a-z])(?=[A-Z])|[^a-zA-Z]+");

    private static final Set<String> VOLATILE_WORDS =
            Set.of(
                    "time", "timestamp", "datetime", "servertime", "date", "ts", "now", "served",
                    "generated", "elapsed", "duration", "took", "latency", "expires", "expiry",
                    "nonce", "token", "ticket", "csrf");

    private static final Pattern TRACE_NAME =
            Pattern.compile("(?:request|trace|correlation|span)[_-]?id", Pattern.CASE_INSENSITIVE);

    private static final Set<String> TRIVIAL =
            Set.of("true", "false", "null", "success", "error", "none");

    /** Text masking stops when more than this part of the body changes. */
    private static final double MAX_MASKED_PART = 0.2;

    private VolatileFields() {
        // Utility class
    }

    /**
     * Returns masked copies of the baseline and the replay, or null when nothing can be masked.
     *
     * @param first the baseline
     * @param second a second response to the baseline request
     * @param replay the response to the replayed request
     */
    static HttpMessage[] mask(HttpMessage first, HttpMessage second, HttpMessage replay) {
        String a = first.getResponseBody().toString();
        String b = second.getResponseBody().toString();
        String c = replay.getResponseBody().toString();
        if (a.equals(b)) {
            return null;
        }
        String[] masked = isJson(a) && isJson(b) && isJson(c) ? maskJson(a, b, c) : maskLines(a, b, c);
        if (masked == null) {
            return null;
        }
        return new HttpMessage[] {withBody(first, masked[0]), withBody(replay, masked[1])};
    }

    private static boolean isJson(String body) {
        String text = body.trim();
        return text.startsWith("{") || text.startsWith("[");
    }

    private static HttpMessage withBody(HttpMessage source, String body) {
        HttpMessage copy = source.cloneAll();
        copy.getResponseBody().setBody(body);
        return copy;
    }

    private static String[] maskJson(String a, String b, String c) {
        try {
            JSON first = JSONSerializer.toJSON(a.trim());
            JSON second = JSONSerializer.toJSON(b.trim());
            JSON replay = JSONSerializer.toJSON(c.trim());
            Counts counts = new Counts();
            walk(first, second, replay, "", counts);
            // Enough stable data must stay. If not, any response can look equal.
            if (!counts.stableData || counts.masked * 2 > counts.total) {
                return null;
            }
            return new String[] {first.toString(), replay.toString()};
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** What the walk found in the single values. */
    private static final class Counts {
        private int total;
        private int masked;
        private boolean stableData;
    }

    // Masks generated single values that differ between the two baseline responses. Never masks
    // an object or an array, because that would hide the data of a record.
    private static void walk(
            Object first, Object second, Object replay, String name, Counts counts) {
        if (first instanceof JSONObject && second instanceof JSONObject
                && replay instanceof JSONObject) {
            JSONObject a = (JSONObject) first;
            JSONObject b = (JSONObject) second;
            JSONObject c = (JSONObject) replay;
            for (Iterator<?> keys = a.keySet().iterator(); keys.hasNext(); ) {
                String key = String.valueOf(keys.next());
                if (!b.has(key) || !c.has(key)) {
                    continue;
                }
                if (isScalar(a.get(key)) && isScalar(b.get(key)) && isScalar(c.get(key))) {
                    if (compare(a.get(key), b.get(key), c.get(key), key, counts)) {
                        a.put(key, MASK);
                        c.put(key, MASK);
                    }
                } else {
                    walk(a.get(key), b.get(key), c.get(key), key, counts);
                }
            }
        } else if (first instanceof JSONArray && second instanceof JSONArray
                && replay instanceof JSONArray) {
            JSONArray a = (JSONArray) first;
            JSONArray b = (JSONArray) second;
            JSONArray c = (JSONArray) replay;
            if (a.size() != b.size() || a.size() != c.size()) {
                return;
            }
            for (int i = 0; i < a.size(); i++) {
                if (isScalar(a.get(i)) && isScalar(b.get(i)) && isScalar(c.get(i))) {
                    if (compare(a.get(i), b.get(i), c.get(i), name, counts)) {
                        a.set(i, MASK);
                        c.set(i, MASK);
                    }
                } else {
                    walk(a.get(i), b.get(i), c.get(i), name, counts);
                }
            }
        }
    }

    // Counts one value. Returns true when the caller must mask it.
    private static boolean compare(
            Object first, Object second, Object replay, String name, Counts counts) {
        counts.total++;
        String a = String.valueOf(first);
        String b = String.valueOf(second);
        String c = String.valueOf(replay);
        if (a.equals(b)) {
            counts.stableData |= a.equals(c) && isData(a);
            return false;
        }
        // Live data, such as a total or a count, is not masked.
        boolean volatileValue =
                isVolatileName(name)
                        || (isGenerated(a) && isGenerated(b) && isGenerated(c));
        if (volatileValue) {
            counts.masked++;
        }
        return volatileValue;
    }

    // Short values and status words do not show that two responses hold the same data.
    private static boolean isData(String value) {
        return value.length() >= 4 && !TRIVIAL.contains(value.toLowerCase(Locale.ROOT));
    }

    // True for names of times, one-time values and trace identifiers.
    private static boolean isVolatileName(String name) {
        for (String word : WORD_BREAK.split(name)) {
            if (VOLATILE_WORDS.contains(word.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return TRACE_NAME.matcher(name).find();
    }

    private static boolean isGenerated(String value) {
        return GENERATED.matcher(value).matches();
    }

    private static boolean isScalar(Object value) {
        return !(value instanceof JSONObject) && !(value instanceof JSONArray);
    }

    // For other text, masks whole lines. The three bodies must have the same number of lines.
    private static String[] maskLines(String a, String b, String c) {
        String[] first = a.split("\n", -1);
        String[] second = b.split("\n", -1);
        String[] replay = c.split("\n", -1);
        if (first.length != second.length || first.length != replay.length) {
            return null;
        }
        int maskedLength = 0;
        for (int i = 0; i < first.length; i++) {
            if (first[i].equals(second[i])) {
                continue;
            }
            // Mask a line only when its three versions differ in generated values alone.
            String shape = withoutGenerated(first[i]);
            if (shape.equals(withoutGenerated(second[i]))
                    && shape.equals(withoutGenerated(replay[i]))) {
                maskedLength += first[i].length();
                first[i] = MASK;
                replay[i] = MASK;
            }
        }
        // A short page on one line could become equal to any other page. Do not mask it.
        if (maskedLength > a.length() * MAX_MASKED_PART) {
            return null;
        }
        return new String[] {String.join("\n", first), String.join("\n", replay)};
    }

    private static String withoutGenerated(String line) {
        return GENERATED.matcher(line).replaceAll(MASK);
    }
}
