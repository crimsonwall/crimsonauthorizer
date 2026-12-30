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

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Extracts and replaces CSRF/nonce/session-verification tokens in requests and responses so
 * replayed requests use the test user's freshly captured tokens instead of the privileged
 * user's tokens.
 */
public final class DynamicTokenHelper {

    private static final Pattern TOKEN_NAME =
            Pattern.compile(
                    "(?i)(csrf|xsrf|nonce|requestverificationtoken|authenticity_token|__requestverificationtoken)");

    private static final Pattern JSON_PAIR =
            Pattern.compile("\"((?:\\\\.|[^\"\\\\])+)\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
    private static final Pattern HTML_INPUT_NAME_FIRST =
            Pattern.compile("(?is)<input[^>]*name\\s*=\\s*[\"']([^\"']+)[\"'][^>]*value\\s*=\\s*[\"']([^\"']*)[\"']");
    private static final Pattern HTML_INPUT_VALUE_FIRST =
            Pattern.compile("(?is)<input[^>]*value\\s*=\\s*[\"']([^\"']*)[\"'][^>]*name\\s*=\\s*[\"']([^\"']+)[\"']");

    private DynamicTokenHelper() {
        // Utility class
    }

    public static boolean isTokenName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        return TOKEN_NAME.matcher(name).find() || "_token".equalsIgnoreCase(name.trim());
    }

    private static String normalizeName(String name) {
        return name == null ? "" : name.trim().toLowerCase(Locale.ROOT);
    }

    public static boolean hasTokens(HttpMessage request) {
        return !extractFromRequest(request).isEmpty();
    }

    /** Extracts token name/value pairs from a request (headers, cookies, query, body). */
    public static Map<String, String> extractFromRequest(HttpMessage request) {
        Map<String, String> tokens = new LinkedHashMap<>();
        if (request == null || request.getRequestHeader() == null) {
            return tokens;
        }
        extractFromHeaders(request.getRequestHeader().getHeaders(), tokens);
        extractFromCookies(request.getRequestHeader().getHeader("Cookie"), tokens);

        try {
            String query = request.getRequestHeader().getURI().getQuery();
            extractFromQueryOrForm(query, tokens);
        } catch (Exception ignored) {
        }

        if (request.getRequestBody() != null) {
            String body = request.getRequestBody().toString();
            extractFromQueryOrForm(body, tokens);
            extractFromJson(body, tokens);
            extractFromHtmlInputs(body, tokens);
        }
        return tokens;
    }

    /** Extracts token name/value pairs from a response (headers, Set-Cookie, body). */
    public static Map<String, String> extractFromResponse(HttpMessage response) {
        Map<String, String> tokens = new LinkedHashMap<>();
        if (response == null) {
            return tokens;
        }
        if (response.getResponseHeader() != null) {
            extractFromHeaders(response.getResponseHeader().getHeaders(), tokens);
            for (String setCookie : response.getResponseHeader().getHeaderValues("Set-Cookie")) {
                String firstPair = setCookie;
                int semi = firstPair.indexOf(';');
                if (semi >= 0) {
                    firstPair = firstPair.substring(0, semi);
                }
                extractFromCookies(firstPair, tokens);
            }
        }
        if (response.getResponseBody() != null) {
            String body = response.getResponseBody().toString();
            extractFromJson(body, tokens);
            extractFromHtmlInputs(body, tokens);
            extractFromQueryOrForm(body, tokens);
        }
        return tokens;
    }

    /** Extracts tokens already present in the test user's configured headers/Cookie header. */
    public static Map<String, String> extractFromUserHeaders(AuthCredentials user) {
        Map<String, String> tokens = new LinkedHashMap<>();
        if (user == null) {
            return tokens;
        }
        for (AuthCredentials.HeaderEntry header : user.getHeaders()) {
            if (isTokenName(header.getName())) {
                tokens.put(normalizeName(header.getName()), header.getValue());
            }
            if ("Cookie".equalsIgnoreCase(header.getName())) {
                extractFromCookies(header.getValue(), tokens);
            }
        }
        return tokens;
    }

    private static void extractFromHeaders(Iterable<HttpHeaderField> headers, Map<String, String> tokens) {
        if (headers == null) {
            return;
        }
        for (HttpHeaderField field : headers) {
            String name = field.getName();
            if (isTokenName(name)) {
                tokens.put(normalizeName(name), field.getValue());
            }
        }
    }

    private static void extractFromCookies(String cookieHeader, Map<String, String> tokens) {
        if (cookieHeader == null || cookieHeader.isEmpty()) {
            return;
        }
        for (String pair : cookieHeader.split(";")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String name = pair.substring(0, eq).trim();
            if (isTokenName(name)) {
                tokens.put(normalizeName(name), pair.substring(eq + 1).trim());
            }
        }
    }

    private static void extractFromQueryOrForm(String content, Map<String, String> tokens) {
        if (content == null || content.isEmpty() || content.length() > 1024 * 1024) {
            return;
        }
        for (String pair : content.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String name = pair.substring(0, eq).trim();
            if (isTokenName(name)) {
                tokens.put(normalizeName(name), pair.substring(eq + 1).trim());
            }
        }
    }

    private static void extractFromJson(String body, Map<String, String> tokens) {
        if (body == null || body.isEmpty() || body.length() > 2 * 1024 * 1024) {
            return;
        }
        Matcher matcher = JSON_PAIR.matcher(body);
        while (matcher.find()) {
            String name = matcher.group(1);
            if (isTokenName(name)) {
                tokens.put(normalizeName(name), matcher.group(2));
            }
        }
    }

    private static void extractFromHtmlInputs(String body, Map<String, String> tokens) {
        if (body == null || body.isEmpty() || body.length() > 2 * 1024 * 1024) {
            return;
        }
        Matcher m1 = HTML_INPUT_NAME_FIRST.matcher(body);
        while (m1.find()) {
            if (isTokenName(m1.group(1))) {
                tokens.put(normalizeName(m1.group(1)), m1.group(2));
            }
        }
        Matcher m2 = HTML_INPUT_VALUE_FIRST.matcher(body);
        while (m2.find()) {
            if (isTokenName(m2.group(2))) {
                tokens.put(normalizeName(m2.group(2)), m2.group(1));
            }
        }
    }

    /**
     * Applies user-specific token replacements to a cloned replay request based on the token
     * fields present in the original request.
     */
    public static void applyTokenReplacements(
            HttpMessage clone, HttpMessage original, Map<String, String> userTokens) {
        if (clone == null || original == null || userTokens == null || userTokens.isEmpty()) {
            return;
        }
        Map<String, String> normalizedUser = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : userTokens.entrySet()) {
            if (entry.getKey() != null && entry.getValue() != null) {
                normalizedUser.put(normalizeName(entry.getKey()), entry.getValue());
            }
        }
        if (normalizedUser.isEmpty()) {
            return;
        }
        Map<String, String> originalTokens = extractFromRequest(original);
        if (originalTokens.isEmpty()) {
            return;
        }

        for (Map.Entry<String, String> token : originalTokens.entrySet()) {
            String name = token.getKey();
            String newValue = normalizedUser.get(name);
            if (newValue == null || newValue.equals(token.getValue())) {
                continue;
            }
            applyToHeaders(clone, name, newValue);
            applyToCookies(clone, name, newValue);
            applyToQuery(clone, name, newValue);
            applyToBody(clone, name, token.getValue(), newValue);
        }
    }

    private static void applyToHeaders(HttpMessage clone, String normalizedName, String newValue) {
        if (clone.getRequestHeader() == null) {
            return;
        }
        for (HttpHeaderField field : clone.getRequestHeader().getHeaders()) {
            String fieldName = field.getName();
            if (fieldName != null
                    && !"Cookie".equalsIgnoreCase(fieldName)
                    && normalizeName(fieldName).equals(normalizedName)) {
                clone.getRequestHeader().setHeader(fieldName, newValue);
            }
        }
    }

    private static void applyToCookies(HttpMessage clone, String normalizedName, String newValue) {
        if (clone.getRequestHeader() == null) {
            return;
        }
        String cookieHeader = clone.getRequestHeader().getHeader("Cookie");
        if (cookieHeader == null || cookieHeader.isEmpty()) {
            return;
        }
        boolean changed = false;
        StringBuilder sb = new StringBuilder();
        for (String pair : cookieHeader.split(";")) {
            String trimmed = pair.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            int eq = trimmed.indexOf('=');
            if (eq > 0) {
                String name = trimmed.substring(0, eq).trim();
                if (normalizeName(name).equals(normalizedName)) {
                    trimmed = name + "=" + newValue;
                    changed = true;
                }
            }
            if (sb.length() > 0) {
                sb.append("; ");
            }
            sb.append(trimmed);
        }
        if (changed) {
            clone.getRequestHeader().setHeader("Cookie", sb.toString());
        }
    }

    private static void applyToQuery(HttpMessage clone, String normalizedName, String newValue) {
        try {
            String url = clone.getRequestHeader().getURI().toString();
            int q = url.indexOf('?');
            if (q < 0) {
                return;
            }
            String base = url.substring(0, q);
            String query = url.substring(q + 1);
            String updated = replaceParams(query, normalizedName, newValue);
            if (!updated.equals(query)) {
                clone.getRequestHeader().setURI(
                        new org.apache.commons.httpclient.URI(base + "?" + updated, true));
            }
        } catch (Exception ignored) {
        }
    }

    private static void applyToBody(
            HttpMessage clone, String normalizedName, String oldValue, String newValue) {
        if (clone.getRequestBody() == null || clone.getRequestBody().length() == 0) {
            return;
        }
        String body = clone.getRequestBody().toString();
        String contentType = clone.getRequestHeader().getHeader("Content-Type");
        String lowerType = contentType != null ? contentType.toLowerCase(Locale.ROOT) : "";
        String updated = body;
        if (lowerType.contains("application/x-www-form-urlencoded") || body.contains("=")) {
            if (lowerType.contains("application/x-www-form-urlencoded")) {
                updated = replaceParams(body, normalizedName, newValue);
            }
        }
        if (updated.equals(body) && oldValue != null && oldValue.length() >= 4) {
            // Replace the literal token value (works for JSON, HTML forms and custom bodies)
            updated = body.replace(oldValue, newValue);
        }
        if (!updated.equals(body)) {
            // Encode with the same charset that decoded the body.
            clone.getRequestBody().setBody(updated);
            clone.getRequestHeader().setContentLength(clone.getRequestBody().length());
        }
    }

    private static String replaceParams(String params, String normalizedName, String newValue) {
        StringBuilder sb = new StringBuilder();
        boolean changed = false;
        for (String pair : params.split("&", -1)) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String name = pair.substring(0, eq).trim();
                if (normalizeName(name).equals(normalizedName)) {
                    String encoded = URLEncoder.encode(newValue, StandardCharsets.UTF_8);
                    pair = pair.substring(0, eq + 1) + encoded;
                    changed = true;
                }
            }
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(pair);
        }
        return changed ? sb.toString() : params;
    }
}
