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

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.apache.commons.httpclient.URI;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/**
 * Validates that test user sessions are still active and caches dynamic tokens (CSRF/nonce)
 * captured from the user's validation response.
 */
public final class SessionValidator {

    private static final Logger LOGGER = LogManager.getLogger(SessionValidator.class);

    /** Default cache TTL in milliseconds (30 seconds). */
    private static final long DEFAULT_TTL_MS = 30000;

    /** Maximum cache entries before triggering eviction. */
    private static final int MAX_CACHE_SIZE = 500;

    /** Outcome of a session validation check. */
    public enum ValidationStatus {
        VALID,
        INVALID,
        ERROR,
        NOT_CONFIGURED,
        /** The ZAP mode does not permit the request. The session is not checked. */
        BLOCKED
    }

    /** Cache of validation results with timestamps and captured tokens. */
    private static final Map<String, CachedValidationResult> validationCache = new ConcurrentHashMap<>();

    private SessionValidator() {
        // Utility class
    }

    /**
     * Checks if a user's session is still valid. Results are cached for 30 seconds. Transport or
     * configuration errors are treated as "assume valid" so transient failures do not produce
     * false INVALID_SESSION verdicts.
     */
    public static boolean isValidSession(AuthCredentials user, HttpMessage originalMessage) {
        return check(user) != ValidationStatus.INVALID;
    }

    /** Gives the session state of a user. Only VALID and INVALID go into the cache. */
    static ValidationStatus check(AuthCredentials user) {
        if (user == null || !user.isValidationEnabled()) {
            return ValidationStatus.NOT_CONFIGURED;
        }

        String validationUrl = user.getValidationUrl();
        String validationRegex = user.getValidationMatchRegex();

        if (validationUrl == null
                || validationUrl.trim().isEmpty()
                || validationRegex == null
                || validationRegex.trim().isEmpty()) {
            return ValidationStatus.NOT_CONFIGURED;
        }

        String cacheKey = buildCacheKey(user);
        long now = System.currentTimeMillis();

        CachedValidationResult cached = validationCache.get(cacheKey);
        if (cached != null && (now - cached.timestamp) < DEFAULT_TTL_MS) {
            return cached.isValid ? ValidationStatus.VALID : ValidationStatus.INVALID;
        }

        ValidationOutcome outcome = performValidation(user, validationUrl, validationRegex);
        if (isResult(outcome.status)) {
            cacheOutcome(
                    cacheKey,
                    System.currentTimeMillis(),
                    outcome.status == ValidationStatus.VALID,
                    outcome.tokens);
        }
        return outcome.status;
    }

    // True when the server gave an answer about the session.
    private static boolean isResult(ValidationStatus status) {
        return status == ValidationStatus.VALID || status == ValidationStatus.INVALID;
    }

    /**
     * Returns dynamic tokens (CSRF/nonce) for a user. Tokens are gathered from the user's
     * configured token headers/cookies and, when a validation/token source URL is configured,
     * from the response to that URL (cached with the session validation result).
     */
    public static Map<String, String> getUserTokens(AuthCredentials user) {
        Map<String, String> tokens = new LinkedHashMap<>(DynamicTokenHelper.extractFromUserHeaders(user));
        if (user == null) {
            return tokens;
        }
        String validationUrl = user.getValidationUrl();
        if (validationUrl == null || validationUrl.trim().isEmpty()) {
            return tokens;
        }

        String cacheKey = buildCacheKey(user);
        long now = System.currentTimeMillis();
        CachedValidationResult cached = validationCache.get(cacheKey);
        if (cached != null && (now - cached.timestamp) < DEFAULT_TTL_MS) {
            tokens.putAll(cached.tokens);
            return tokens;
        }

        ValidationOutcome outcome = performValidation(
                user, validationUrl, user.getValidationMatchRegex());
        if (isResult(outcome.status)) {
            cacheOutcome(cacheKey, System.currentTimeMillis(),
                    outcome.status == ValidationStatus.VALID, outcome.tokens);
            tokens.putAll(outcome.tokens);
        }
        return tokens;
    }

    private static void cacheOutcome(
            String cacheKey, long timestamp, boolean isValid, Map<String, String> tokens) {
        validationCache.put(
                cacheKey,
                new CachedValidationResult(
                        timestamp,
                        isValid,
                        tokens != null
                                ? Collections.unmodifiableMap(new LinkedHashMap<>(tokens))
                                : Collections.emptyMap()));
        if (validationCache.size() > MAX_CACHE_SIZE) {
            validationCache.entrySet()
                    .removeIf(e -> (timestamp - e.getValue().timestamp) >= DEFAULT_TTL_MS);
        }
    }

    /** Performs an uncached validation check, used by the UI "Test Validation" button. */
    public static ValidationStatus validateNow(AuthCredentials user) {
        if (user == null || !user.isValidationEnabled()) {
            return ValidationStatus.NOT_CONFIGURED;
        }
        String url = user.getValidationUrl();
        String regex = user.getValidationMatchRegex();
        if (url == null || url.trim().isEmpty() || regex == null || regex.trim().isEmpty()) {
            return ValidationStatus.NOT_CONFIGURED;
        }
        return performValidation(user, url, regex).status;
    }

    private static String buildCacheKey(AuthCredentials user) {
        StringBuilder sb = new StringBuilder();
        sb.append(user.getUserName())
                .append('|')
                .append(user.getValidationUrl())
                .append('|')
                .append(user.getValidationMatchRegex());
        for (AuthCredentials.HeaderEntry header : user.getHeaders()) {
            sb.append('|').append(header.getName()).append(':').append(header.getValue());
        }
        return sb.toString();
    }

    /** Performs the actual validation/token capture request. */
    private static ValidationOutcome performValidation(
            AuthCredentials user, String validationUrl, String validationRegex) {
        Pattern pattern = null;
        if (validationRegex != null && !validationRegex.trim().isEmpty()) {
            try {
                pattern = Pattern.compile(validationRegex);
            } catch (PatternSyntaxException e) {
                LOGGER.warn("Invalid validation regex for user '{}': {}",
                        user.getUserName(), e.getMessage());
                return new ValidationOutcome(ValidationStatus.ERROR, Collections.emptyMap());
            }
        }

        try {
            URI uri = new URI(validationUrl, true);
            HttpMessage validationMsg = new HttpMessage(uri);
            validationMsg.getRequestHeader().setMethod("GET");
            validationMsg.getRequestHeader().setURI(uri);

            for (AuthCredentials.HeaderEntry header : user.getHeaders()) {
                if (header.getName() != null && !header.getName().trim().isEmpty()) {
                    validationMsg.getRequestHeader().setHeader(header.getName(), header.getValue());
                }
            }

            validationMsg.setUserObject(AuthorizationTester.REPLAY_MARKER);

            // The validation URL is not the tested URL. Apply the mode rule to it also.
            String blocked = ModeGuard.reasonFor(validationMsg);
            if (blocked != null) {
                LOGGER.warn("Session validation for user '{}' not sent: {}",
                        user.getUserName(), blocked);
                return new ValidationOutcome(ValidationStatus.BLOCKED, Collections.emptyMap());
            }

            HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
            sender.setUseCookies(false);
            AuthorizationTester.send(sender, validationMsg);

            if (validationMsg.getResponseHeader() == null
                    || validationMsg.getResponseHeader().getStatusCode() <= 0
                    || validationMsg.getResponseHeader().getStatusCode() >= 500) {
                return new ValidationOutcome(ValidationStatus.ERROR, Collections.emptyMap());
            }

            Map<String, String> tokens =
                    new LinkedHashMap<>(DynamicTokenHelper.extractFromUserHeaders(user));
            tokens.putAll(DynamicTokenHelper.extractFromResponse(validationMsg));

            boolean matches;
            if (pattern == null) {
                matches = validationMsg.getResponseHeader().getStatusCode() < 400;
            } else if (validationMsg.getResponseBody() != null) {
                String responseBody = validationMsg.getResponseBody().toString();
                matches = pattern.matcher(responseBody).find();
            } else {
                matches = false;
            }

            LOGGER.debug("Session validation for user '{}' -> {} (tokens captured: {})",
                    user.getUserName(), matches ? "VALID" : "INVALID", tokens.size());

            return new ValidationOutcome(
                    matches ? ValidationStatus.VALID : ValidationStatus.INVALID, tokens);
        } catch (Exception e) {
            LOGGER.warn("Error validating session for user '{}': {}",
                    user.getUserName(), e.getMessage());
            return new ValidationOutcome(ValidationStatus.ERROR, Collections.emptyMap());
        }
    }

    /** Clears the validation/token cache. */
    public static void clearCache() {
        validationCache.clear();
    }

    private static class ValidationOutcome {
        final ValidationStatus status;
        final Map<String, String> tokens;

        ValidationOutcome(ValidationStatus status, Map<String, String> tokens) {
            this.status = status;
            this.tokens = tokens != null ? tokens : Collections.emptyMap();
        }
    }

    /** Cached validation result with timestamp and captured tokens. */
    private static class CachedValidationResult {
        final long timestamp;
        final boolean isValid;
        final Map<String, String> tokens;

        CachedValidationResult(long timestamp, boolean isValid, Map<String, String> tokens) {
            this.timestamp = timestamp;
            this.isValid = isValid;
            this.tokens = tokens;
        }
    }
}
