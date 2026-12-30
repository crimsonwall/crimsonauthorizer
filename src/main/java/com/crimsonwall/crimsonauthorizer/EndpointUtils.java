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

import java.util.regex.Pattern;

/** Normalises request URLs into endpoint templates for grouping results. */
public final class EndpointUtils {

    private static final Pattern UUID =
            Pattern.compile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final Pattern LONG_HEX = Pattern.compile("(?i)^[0-9a-f]{8,}$");
    private static final Pattern NUMBER = Pattern.compile("^\\d+$");

    private EndpointUtils() {
        // Utility class
    }

    /** Returns a normalised endpoint key for a method + URL pair. */
    public static String endpointKey(String method, String url) {
        String m = method != null ? method.toUpperCase() : "";
        return m + " " + normalizePath(url);
    }

    /** Returns the normalised path template with query/fragment stripped and dynamic IDs collapsed. */
    public static String normalizePath(String url) {
        if (url == null || url.isEmpty()) {
            return "";
        }
        String path = url;
        int schemeIdx = path.indexOf("://");
        if (schemeIdx >= 0) {
            int slash = path.indexOf('/', schemeIdx + 3);
            path = slash >= 0 ? path.substring(slash) : "/";
        }
        int queryIdx = path.indexOf('?');
        if (queryIdx >= 0) {
            path = path.substring(0, queryIdx);
        }
        int fragmentIdx = path.indexOf('#');
        if (fragmentIdx >= 0) {
            path = path.substring(0, fragmentIdx);
        }
        if (path.isEmpty()) {
            return "/";
        }
        boolean trailingSlash = path.length() > 1 && path.endsWith("/");
        if (trailingSlash) {
            path = path.substring(0, path.length() - 1);
        }
        String[] parts = path.split("/");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            String segment = parts[i];
            if (i == 0 && segment.isEmpty()) {
                sb.append('/');
                continue;
            }
            if (i > 1 || !sb.toString().equals("/")) {
                // separator handled below
            }
            String normalised = normalizeSegment(segment);
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '/') {
                sb.append('/');
            }
            sb.append(normalised);
        }
        if (sb.length() == 0) {
            return "/";
        }
        return sb.toString();
    }

    private static String normalizeSegment(String segment) {
        if (segment == null || segment.isEmpty()) {
            return segment;
        }
        if (UUID.matcher(segment).matches()
                || NUMBER.matcher(segment).matches()
                || LONG_HEX.matcher(segment).matches()) {
            return "{id}";
        }
        return segment;
    }
}
