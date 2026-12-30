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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;

/** Creates modified copies of HTTP messages with substituted credentials and applied rules. */
public class RequestModifier {

    private static final Logger LOGGER = LogManager.getLogger(RequestModifier.class);

    private static final List<String> DEFAULT_AUTH_HEADERS =
            Arrays.asList(
                    "Cookie", "Authorization", "If-None-Match",
                    "If-Modified-Since", "If-Range", "If-Match");

    /**
     * Creates an unauthenticated version of the message by removing authentication-related headers.
     *
     * @param original The original authenticated message.
     * @param headersToStrip Header names to remove. If null, defaults are used. If an empty list
     *     is given, no headers are stripped.
     * @param headerRegexToStrip Regex patterns — any header whose name matches is removed.
     * @param maxMessageSize Maximum message size in bytes (0 for no limit).
     * @return A cloned message with auth headers removed, or null if message is too large.
     */
    public static HttpMessage createUnauthenticatedRequest(
            HttpMessage original, List<String> headersToStrip, List<String> headerRegexToStrip,
            int maxMessageSize) {
        try {
            if (maxMessageSize > 0) {
                int msgSize = getMessageSize(original);
                if (msgSize > maxMessageSize) {
                    LOGGER.warn("Message too large ({}), skipping unauthenticated test", formatSize(msgSize));
                    return null;
                }
            }

            HttpMessage clone = cloneMessage(original);
            List<String> toStrip =
                    headersToStrip != null ? new ArrayList<>(headersToStrip) : new ArrayList<>(DEFAULT_AUTH_HEADERS);
            stripAuthHeaders(clone, toStrip, headerRegexToStrip);
            return clone;
        } catch (Exception e) {
            LOGGER.error("Failed to create unauthenticated request", e);
            return null;
        }
    }

    /** Creates an unauthenticated request with exact header list and no regex stripping. */
    public static HttpMessage createUnauthenticatedRequest(
            HttpMessage original, List<String> headersToStrip, int maxMessageSize) {
        return createUnauthenticatedRequest(original, headersToStrip, null, maxMessageSize);
    }

    /** Creates an unauthenticated request using the default set of auth headers to strip. */
    public static HttpMessage createUnauthenticatedRequest(HttpMessage original, int maxMessageSize) {
        return createUnauthenticatedRequest(original, DEFAULT_AUTH_HEADERS, null, maxMessageSize);
    }

    /**
     * Creates a user-specific version of the message by applying match/replace rules then injecting
     * the user's credential headers.
     *
     * <p>Headers are only injected if they already exist in the original request. The method returns
     * null when none of them exists, or when the user is bound to another host.
     *
     * @param original The original authenticated message.
     * @param credentials The user's authentication credentials.
     * @param matchReplaceRules Optional match/replace rules to apply before credential injection.
     * @param headersToStrip Header names to remove before injecting credentials. Null uses defaults;
     *     an empty list strips nothing.
     * @param headerRegexToStrip Regex patterns — any header whose name matches is removed.
     * @param maxMessageSize Maximum message size in bytes (0 for no limit).
     * @return A cloned message with injected credentials, or null if the request has none of the
     *     user's headers, the host is not allowed, or the message is too large.
     */
    public static HttpMessage createUserRequest(
            HttpMessage original,
            AuthCredentials credentials,
            List<MatchReplaceRule> matchReplaceRules,
            List<String> headersToStrip,
            List<String> headerRegexToStrip,
            int maxMessageSize) {
        return createUserRequest(
                original,
                credentials,
                matchReplaceRules,
                headersToStrip,
                headerRegexToStrip,
                maxMessageSize,
                null);
    }

    public static HttpMessage createUserRequest(
            HttpMessage original,
            AuthCredentials credentials,
            List<MatchReplaceRule> matchReplaceRules,
            List<String> headersToStrip,
            List<String> headerRegexToStrip,
            int maxMessageSize,
            Map<String, String> tokenReplacements) {

        try {
            if (maxMessageSize > 0) {
                int msgSize = getMessageSize(original);
                if (msgSize > maxMessageSize) {
                    LOGGER.warn("Message too large ({}), skipping user '{}' test",
                            formatSize(msgSize), credentials.getUserName());
                    return null;
                }
            }

            HttpMessage clone = cloneMessage(original);

            List<String> toStrip =
                    headersToStrip != null ? new ArrayList<>(headersToStrip) : new ArrayList<>(DEFAULT_AUTH_HEADERS);
            stripAuthHeaders(clone, toStrip, headerRegexToStrip);

            if (matchReplaceRules != null) {
                applyMatchReplaceRules(clone, matchReplaceRules);
            }

            // Never send credentials to a host that they are not bound to.
            String host = original.getRequestHeader().getURI().getHost();
            if (!credentials.getAllowedHosts().isEmpty()
                    && (host == null
                            || !credentials.getAllowedHosts()
                                    .contains(host.toLowerCase(Locale.ROOT)))) {
                LOGGER.debug("Skipping user '{}': not bound to host {}",
                        credentials.getUserName(), host);
                return null;
            }

            // Inject only headers that the original request has. A new header could leak a
            // credential to a server that never received it.
            boolean injected = false;
            for (AuthCredentials.HeaderEntry header : credentials.getHeaders()) {
                String headerName = header.getName();
                if (headerName != null
                        && !headerName.trim().isEmpty()
                        && original.getRequestHeader().getHeader(headerName) != null) {
                    clone.getRequestHeader().setHeader(headerName, header.getValue());
                    injected = true;
                }
            }
            if (!injected && !credentials.getHeaders().isEmpty()) {
                LOGGER.debug("Skipping user '{}': no credential header in original request for {}",
                        credentials.getUserName(), original.getRequestHeader().getURI());
                return null;
            }

            if (tokenReplacements != null && !tokenReplacements.isEmpty()) {
                DynamicTokenHelper.applyTokenReplacements(clone, original, tokenReplacements);
            }

            return clone;
        } catch (Exception e) {
            LOGGER.error("Failed to create user request for {}", credentials.getUserName(), e);
            return null;
        }
    }

    /** Creates a user request with exact header list and no regex stripping. */
    public static HttpMessage createUserRequest(
            HttpMessage original,
            AuthCredentials credentials,
            List<MatchReplaceRule> matchReplaceRules,
            List<String> headersToStrip,
            int maxMessageSize) {
        return createUserRequest(
                original, credentials, matchReplaceRules, headersToStrip, null, maxMessageSize);
    }

    /** Creates a user request using the default set of auth headers to strip. */
    public static HttpMessage createUserRequest(
            HttpMessage original,
            AuthCredentials credentials,
            List<MatchReplaceRule> matchReplaceRules,
            int maxMessageSize) {
        return createUserRequest(
                original,
                credentials,
                matchReplaceRules,
                DEFAULT_AUTH_HEADERS,
                null,
                maxMessageSize);
    }

    /** Deep-clones an HttpMessage so modifications don't affect the original. */
    public static HttpMessage cloneMessage(HttpMessage original) throws Exception {
        if (original == null) {
            throw new IllegalArgumentException("original message is null");
        }
        HttpMessage clone = original.cloneRequest();
        clone.setUserObject(null);
        return clone;
    }

    private static final Map<String, Pattern> regexCache = new ConcurrentHashMap<>();

    /**
     * Removes the specified headers from the message, by exact name and/or regex pattern.
     */
    private static void stripAuthHeaders(
            HttpMessage msg, List<String> headersToStrip, List<String> headerRegexToStrip) {

        List<String> exact = headersToStrip != null ? headersToStrip : DEFAULT_AUTH_HEADERS;

        Set<String> stripLower = new HashSet<>();
        for (String h : exact) {
            if (h != null && !h.trim().isEmpty()) {
                stripLower.add(h.trim().toLowerCase(Locale.ROOT));
            }
        }

        // Read actual header names and remove them using the exact stored name.
        List<String> namesToRemove = new ArrayList<>();
        for (HttpHeaderField header : msg.getRequestHeader().getHeaders()) {
            String name = header.getName();
            if (name != null && stripLower.contains(name.toLowerCase(Locale.ROOT))) {
                namesToRemove.add(name);
            }
        }
        for (String name : namesToRemove) {
            msg.getRequestHeader().setHeader(name, null);
        }

        if (headerRegexToStrip != null && !headerRegexToStrip.isEmpty()) {
            namesToRemove.clear();
            for (HttpHeaderField header : msg.getRequestHeader().getHeaders()) {
                String name = header.getName();
                if (name == null) {
                    continue;
                }
                for (String regex : headerRegexToStrip) {
                    if (regex == null || regex.trim().isEmpty()) {
                        continue;
                    }
                    Pattern p = getCachedPattern(regex.trim());
                    if (p != null && p.matcher(name).matches()) {
                        namesToRemove.add(name);
                        break;
                    }
                }
            }
            for (String name : namesToRemove) {
                msg.getRequestHeader().setHeader(name, null);
            }
        }
    }

    private static Pattern getCachedPattern(String regex) {
        Pattern cached = regexCache.get(regex);
        if (cached != null) {
            return cached;
        }
        try {
            Pattern compiled = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
            regexCache.put(regex, compiled);
            return compiled;
        } catch (PatternSyntaxException e) {
            return null;
        }
    }

    /** Applies match/replace rules to the message. */
    private static void applyMatchReplaceRules(HttpMessage msg, List<MatchReplaceRule> rules) {
        for (MatchReplaceRule rule : rules) {
            if (rule == null || !rule.isEnabled()) {
                continue;
            }
            applySingleRule(msg, rule);
        }
    }

    private static void applySingleRule(HttpMessage msg, MatchReplaceRule rule) {
        try {
            switch (rule.getTarget()) {
                case HEADERS_SIMPLE:
                    {
                        String headers = msg.getRequestHeader().getHeadersAsString();
                        if (headers.contains(rule.getMatchPattern())) {
                            String newHeaders =
                                    headers.replace(rule.getMatchPattern(), rule.getReplacePattern());
                            rebuildHeaders(msg, newHeaders);
                        }
                        break;
                    }
                case HEADERS_REGEX:
                    {
                        Pattern p = rule.getCompiledRegex();
                        if (p != null) {
                            String headers = msg.getRequestHeader().getHeadersAsString();
                            Matcher m = p.matcher(headers);
                            if (m.find()) {
                                String newHeaders = m.replaceAll(rule.getReplacePattern());
                                rebuildHeaders(msg, newHeaders);
                            }
                        }
                        break;
                    }
                case BODY_SIMPLE:
                    {
                        String body = msg.getRequestBody().toString();
                        if (body.contains(rule.getMatchPattern())) {
                            String newBody = body.replace(rule.getMatchPattern(), rule.getReplacePattern());
                            setRequestBody(msg, newBody);
                        }
                        break;
                    }
                case BODY_REGEX:
                    {
                        Pattern p = rule.getCompiledRegex();
                        if (p != null) {
                            String body = msg.getRequestBody().toString();
                            Matcher m = p.matcher(body);
                            if (m.find()) {
                                String newBody = m.replaceAll(rule.getReplacePattern());
                                setRequestBody(msg, newBody);
                            }
                        }
                        break;
                    }
                default:
                    break;
            }
        } catch (RuntimeException e) {
            LOGGER.warn("Failed to apply match/replace rule '{}': {}", rule, e.getMessage());
        }
    }

    private static void setRequestBody(HttpMessage msg, String newBody) {
        // Encode with the same charset that decoded the body, so other bytes do not change.
        msg.getRequestBody().setBody(newBody);
        msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
    }

    /** Rebuilds request headers from a raw header string, removing headers no longer present. */
    private static void rebuildHeaders(HttpMessage msg, String newHeaders) {
        List<String> currentNames = new ArrayList<>();
        for (HttpHeaderField field : msg.getRequestHeader().getHeaders()) {
            if (!currentNames.contains(field.getName())) {
                currentNames.add(field.getName());
            }
        }
        for (String name : currentNames) {
            msg.getRequestHeader().setHeader(name, null);
        }

        String[] lines = newHeaders.split("\\r?\\n");
        for (String line : lines) {
            int colonIdx = line.indexOf(':');
            if (colonIdx > 0) {
                String name = line.substring(0, colonIdx).trim();
                String value = line.substring(colonIdx + 1).trim();
                if (!name.isEmpty()) {
                    msg.getRequestHeader().addHeader(name, value);
                }
            }
        }
    }

    /** Calculates the total size of an HTTP message (headers + body) in bytes. */
    private static int getMessageSize(HttpMessage msg) {
        int size = 0;
        if (msg.getRequestHeader() != null) {
            size += msg.getRequestHeader().toString().getBytes(StandardCharsets.UTF_8).length;
        }
        if (msg.getRequestBody() != null) {
            size += msg.getRequestBody().length();
        }
        if (msg.getResponseHeader() != null) {
            size += msg.getResponseHeader().toString().getBytes(StandardCharsets.UTF_8).length;
        }
        if (msg.getResponseBody() != null) {
            size += msg.getResponseBody().length();
        }
        return size;
    }

    /** Formats a byte count as a human-readable string. */
    private static String formatSize(int bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        if (bytes < 1024 * 1024) {
            return String.format("%.1f KB", bytes / 1024.0);
        }
        return String.format("%.1f MB", bytes / (1024.0 * 1024));
    }
}
