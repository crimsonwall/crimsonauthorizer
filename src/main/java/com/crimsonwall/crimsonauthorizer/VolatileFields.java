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
            walk(first, second, replay);
            return new String[] {first.toString(), replay.toString()};
        } catch (RuntimeException e) {
            return null;
        }
    }

    // Masks each single value that differs between the two baseline responses. Never masks an
    // object or an array, because that would hide the data of a record.
    private static void walk(Object first, Object second, Object replay) {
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
                    if (!String.valueOf(a.get(key)).equals(String.valueOf(b.get(key)))) {
                        a.put(key, MASK);
                        c.put(key, MASK);
                    }
                } else {
                    walk(a.get(key), b.get(key), c.get(key));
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
                    if (!String.valueOf(a.get(i)).equals(String.valueOf(b.get(i)))) {
                        a.set(i, MASK);
                        c.set(i, MASK);
                    }
                } else {
                    walk(a.get(i), b.get(i), c.get(i));
                }
            }
        }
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
            if (!first[i].equals(second[i])) {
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
}
