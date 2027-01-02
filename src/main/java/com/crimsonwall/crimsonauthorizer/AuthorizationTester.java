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
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/**
 * Orchestrates authorization testing: takes an intercepted request, replays it with modified
 * credentials for each configured user (and optionally unauthenticated), then evaluates enforcement
 * status by comparing responses.
 */
public class AuthorizationTester {

    private static final Logger LOGGER = LogManager.getLogger(AuthorizationTester.class);

    /** Marker set on replayed messages to prevent infinite interception loops. */
    public static final String REPLAY_MARKER = "CrimsonAutorize";

    /** Reason code for a user who is not allowed to use the host of the request. */
    static final String HOST_NOT_ALLOWED = "HOST_NOT_ALLOWED";

    /** Set while this add-on sends a request. ZAP notifies listeners on the same thread. */
    private static final ThreadLocal<Boolean> SENDING = ThreadLocal.withInitial(() -> false);

    /** Says if an unbound test user can bind to the host of a request. */
    private final Predicate<HttpMessage> trustedTarget;

    public AuthorizationTester() {
        this(msg -> false);
    }

    public AuthorizationTester(Predicate<HttpMessage> trustedTarget) {
        this(trustedTarget, AuthorizationTester::send);
    }

    AuthorizationTester(Predicate<HttpMessage> trustedTarget, Transport transport) {
        this.trustedTarget = trustedTarget;
        this.transport = transport;
    }

    /** Sends a request. Tests replace it to run without a network. */
    interface Transport {
        void send(HttpSender sender, HttpMessage msg) throws java.io.IOException;
    }

    private final Transport transport;

    /** True while the current thread sends a request of this add-on. */
    static boolean isOwnSend() {
        return SENDING.get();
    }

    static void send(HttpSender sender, HttpMessage msg) throws java.io.IOException {
        // The last check. The mode can change during a run.
        String blocked = ModeGuard.reasonFor(msg);
        if (blocked != null) {
            throw new java.io.IOException("Request not sent: " + blocked);
        }
        SENDING.set(true);
        try {
            sender.sendAndReceive(msg);
        } finally {
            SENDING.remove();
        }
    }

    // Gives the reason code when a request must not go out now. Returns null when it can go.
    private static String refusal(HttpMessage msg, RunPolicy policy) {
        if (Thread.currentThread().isInterrupted() || (policy != null && policy.isStopped())) {
            return AuthorizationResult.STOPPED;
        }
        return ModeGuard.reasonFor(msg);
    }

    private static HttpSender newSender() {
        HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
        // The global cookie store would add a session to the unauthenticated request.
        sender.setUseCookies(false);
        return sender;
    }

    // A 304 baseline has no content. Ask again without the conditional headers.
    private HttpMessage freshBaseline(HttpMessage original, RunPolicy policy) {
        try {
            if (original.getResponseHeader().getStatusCode() != 304
                    || (policy != null && !policy.canSend())) {
                return original;
            }
            HttpMessage fresh = RequestModifier.cloneMessage(original);
            for (String name :
                    new String[] {"If-None-Match", "If-Modified-Since", "If-Range", "If-Match"}) {
                fresh.getRequestHeader().setHeader(name, null);
            }
            if (policy != null) {
                policy.waitTurn();
            }
            if (refusal(fresh, policy) != null) {
                return original;
            }
            transport.send(newSender(), fresh);
            if (policy != null) {
                policy.recordResponse(fresh);
            }
            return fresh;
        } catch (Exception e) {
            LOGGER.warn("Could not get a new baseline: {}", e.getMessage());
            return original;
        }
    }

    /**
     * Tests a single intercepted request against all configured users and optionally unauthenticated
     * access.
     */
    public AuthorizationResult testRequest(
            HttpMessage originalMessage,
            List<AuthCredentials> users,
            boolean testUnauthenticated,
            List<EnforcementDetectorRule> unauthDetectorRules,
            boolean useAndLogic,
            List<String> authHeadersToStrip,
            List<String> authHeaderRegexToStrip,
            int maxMessageSize,
            int bodySimilarityThreshold,
            java.util.List<java.util.regex.Pattern> bodyStripRegexes,
            boolean replaceDynamicTokens,
            boolean useZapUsers,
            RunPolicy policy) {

        HttpMessage snapshot = originalMessage.cloneAll();
        snapshot.setUserObject(null);
        snapshot = freshBaseline(snapshot, policy);

        String method = snapshot.getRequestHeader().getMethod();
        String url = snapshot.getRequestHeader().getURI().toString();
        int origLength =
                snapshot.getResponseBody() != null ? snapshot.getResponseBody().length() : 0;

        AuthorizationResult result = new AuthorizationResult(0, method, url, snapshot, origLength);
        HttpSender sender = newSender();
        SecondBaseline second = new SecondBaseline(sender, snapshot, policy);

        if (testUnauthenticated) {
            testUnauthenticated(
                    sender, snapshot, result, unauthDetectorRules, useAndLogic,
                    authHeadersToStrip, authHeaderRegexToStrip, maxMessageSize,
                    bodySimilarityThreshold, bodyStripRegexes, policy, second);
        }

        // A stopped run still visits each user, so that the result shows who was not tested.
        for (AuthCredentials user : users) {
            if (user == null) {
                continue;
            }
            if (!user.isEnabled()) {
                result.addUserResult(
                        new AuthorizationResult.UserTestResult(
                                user.getUserName(), null, EnforcementStatus.DISABLED));
                continue;
            }
            testUser(sender, snapshot, user, result, useAndLogic,
                    authHeadersToStrip, authHeaderRegexToStrip, maxMessageSize,
                    bodySimilarityThreshold, bodyStripRegexes, replaceDynamicTokens,
                    useZapUsers, policy, second);
        }

        return result;
    }

    private void testUnauthenticated(
            HttpSender sender,
            HttpMessage original,
            AuthorizationResult result,
            List<EnforcementDetectorRule> detectorRules,
            boolean useAndLogic,
            List<String> authHeadersToStrip,
            List<String> authHeaderRegexToStrip,
            int maxMessageSize,
            int bodySimilarityThreshold,
            java.util.List<java.util.regex.Pattern> bodyStripRegexes,
            RunPolicy policy,
            SecondBaseline second) {

        try {
            HttpMessage unauthMsg =
                    RequestModifier.createUnauthenticatedRequest(
                            original, authHeadersToStrip, authHeaderRegexToStrip, maxMessageSize);
            if (unauthMsg == null) {
                LOGGER.warn("Failed to create unauthenticated request for {}", result.getUrl());
                result.setUnauthenticatedStatus(EnforcementStatus.UNDETERMINED);
                return;
            }

            if (policy != null && !policy.canSend()) {
                skipUnauthenticated(result, AuthorizationResult.REQUEST_BUDGET);
                return;
            }
            if (policy != null) {
                policy.waitTurn();
            }
            String blocked = refusal(unauthMsg, policy);
            if (blocked != null) {
                skipUnauthenticated(result, blocked);
                return;
            }
            unauthMsg.setUserObject(REPLAY_MARKER);
            transport.send(sender, unauthMsg);
            if (policy != null) {
                policy.recordResponse(unauthMsg);
            }

            DetectionOutcome outcome =
                    EnforcementDetector.evaluate(original, unauthMsg, detectorRules, useAndLogic,
                            bodySimilarityThreshold, bodyStripRegexes);
            outcome = ignoreVolatileFields(outcome, original, unauthMsg,
                    bodySimilarityThreshold, bodyStripRegexes, second);
            EnforcementStatus status = outcome.getStatus();

            result.setUnauthenticatedMessage(unauthMsg);
            result.setUnauthenticatedStatus(status);
            result.setUnauthenticatedConfidence(outcome.getConfidence());
            result.setUnauthenticatedReasons(outcome.getReasonCodes());

            LOGGER.debug(
                    "Unauthenticated test for {} -> {}", result.getUrl(), status.getDisplayText());

        } catch (Exception e) {
            LOGGER.error("Error testing unauthenticated access for {}", result.getUrl(), e);
            result.setUnauthenticatedStatus(EnforcementStatus.UNDETERMINED);
        }
    }

    private static void skipUnauthenticated(AuthorizationResult result, String reason) {
        result.setUnauthenticatedStatus(EnforcementStatus.SKIPPED);
        result.setUnauthenticatedReasons(reason);
    }

    private static void skipUser(
            AuthCredentials user, AuthorizationResult result, String reason) {
        AuthorizationResult.UserTestResult skipped =
                new AuthorizationResult.UserTestResult(
                        user.getUserName(), null, EnforcementStatus.SKIPPED);
        skipped.setReasonCodes(reason);
        result.addUserResult(skipped);
    }

    private void testUser(
            HttpSender sender,
            HttpMessage original,
            AuthCredentials user,
            AuthorizationResult result,
            boolean useAndLogic,
            List<String> authHeadersToStrip,
            List<String> authHeaderRegexToStrip,
            int maxMessageSize,
            int bodySimilarityThreshold,
            java.util.List<java.util.regex.Pattern> bodyStripRegexes,
            boolean replaceDynamicTokens,
            boolean useZapUsers,
            RunPolicy policy,
            SecondBaseline second) {

        try {
            if (policy != null && !policy.canSend()) {
                skipUser(user, result, AuthorizationResult.REQUEST_BUDGET);
                return;
            }
            // Check before the session validation, because that sends a request.
            String ended = refusal(original, policy);
            if (ended != null) {
                skipUser(user, result, ended);
                return;
            }
            String host = original.getRequestHeader().getURI().getHost();
            boolean trusted = trustedTarget.test(original);
            if (!user.canUseHost(host, trusted)) {
                skipHost(user, result);
                return;
            }
            // Check session validity before testing
            SessionValidator.ValidationStatus session = SessionValidator.check(user);
            if (session == SessionValidator.ValidationStatus.INVALID) {
                LOGGER.debug("User '{}' session invalid, marking as INVALID_SESSION for {}",
                        user.getUserName(), result.getUrl());
                result.addUserResult(
                        new AuthorizationResult.UserTestResult(
                                user.getUserName(), null, EnforcementStatus.INVALID_SESSION));
                return;
            }

            Map<String, String> tokenReplacements = Collections.emptyMap();
            if (replaceDynamicTokens
                    && DynamicTokenHelper.hasTokens(original)
                    && refusal(original, policy) == null) {
                tokenReplacements = SessionValidator.getUserTokens(user);
            }
            HttpMessage userMsg =
                    RequestModifier.createUserRequest(
                            original,
                            user,
                            user.getMatchReplaceRules(),
                            authHeadersToStrip,
                            authHeaderRegexToStrip,
                            maxMessageSize,
                            tokenReplacements);

            if (userMsg == null) {
                LOGGER.debug(
                        "Skipping user '{}' for {} (required headers not present in original request)",
                        user.getUserName(),
                        result.getUrl());
                result.addUserResult(
                        new AuthorizationResult.UserTestResult(
                                user.getUserName(), null, EnforcementStatus.SKIPPED));
                return;
            }

            // Bind only now. The request is known to carry a credential header of this user.
            if (!user.bindToHost(host, trusted)) {
                skipHost(user, result);
                return;
            }

            if (policy != null) {
                policy.waitTurn();
            }
            String blocked = refusal(userMsg, policy);
            if (blocked != null) {
                skipUser(user, result, blocked);
                return;
            }
            userMsg.setUserObject(REPLAY_MARKER);
            if (useZapUsers) {
                org.zaproxy.zap.users.User zapUser = ZapUserResolver.findUser(user.getUserName());
                if (zapUser != null) {
                    userMsg.setRequestingUser(zapUser);
                }
            }
            HttpSender userSender = sender;
            if (userMsg.getRequestingUser() != null) {
                // ZAP session management needs cookies for a ZAP user.
                userSender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
            }
            transport.send(userSender, userMsg);
            if (policy != null) {
                policy.recordResponse(userMsg);
            }

            List<EnforcementDetectorRule> rules = user.getDetectorRules();
            DetectionOutcome outcome =
                    EnforcementDetector.evaluate(original, userMsg, rules, useAndLogic,
                            bodySimilarityThreshold, bodyStripRegexes);
            outcome = ignoreVolatileFields(outcome, original, userMsg,
                    bodySimilarityThreshold, bodyStripRegexes, second);
            outcome = resolveBlockPage(outcome, original, result);
            EnforcementStatus status = outcome.getStatus();
            String reasons = outcome.getReasonCodes();
            DetectionOutcome.Confidence confidence = outcome.getConfidence();
            // The server can reject the old CSRF token. That is not an authorization check.
            if (status == EnforcementStatus.ENFORCED
                    && isUnreplacedTokenCase(original, userMsg)) {
                status = EnforcementStatus.UNDETERMINED;
                confidence = DetectionOutcome.Confidence.LOW;
                reasons = "CSRF_TOKEN_NOT_REPLACED";
            }
            // The ZAP mode refused the validation. An expired session can look like a pass.
            if (status == EnforcementStatus.ENFORCED
                    && session == SessionValidator.ValidationStatus.BLOCKED) {
                status = EnforcementStatus.UNDETERMINED;
                confidence = DetectionOutcome.Confidence.LOW;
                reasons = "SESSION_NOT_VERIFIED";
            }

            int responseLength =
                    userMsg.getResponseBody() != null ? userMsg.getResponseBody().length() : 0;
            int statusCode =
                    userMsg.getResponseHeader() != null
                            ? userMsg.getResponseHeader().getStatusCode()
                            : 0;
            AuthorizationResult.UserTestResult utr = new AuthorizationResult.UserTestResult(
                    user.getUserName(), userMsg, status, responseLength, statusCode);
            utr.setConfidence(confidence);
            utr.setReasonCodes(reasons);
            result.addUserResult(utr);

            LOGGER.debug(
                    "User '{}' test for {} -> {}",
                    user.getUserName(),
                    result.getUrl(),
                    status.getDisplayText());

        } catch (Exception e) {
            LOGGER.error(
                    "Error testing user '{}' access for {}",
                    user.getUserName(),
                    result.getUrl(),
                    e);
            result.addUserResult(
                    new AuthorizationResult.UserTestResult(
                            user.getUserName(), null, EnforcementStatus.UNDETERMINED));
        }
    }

    private static void skipHost(AuthCredentials user, AuthorizationResult result) {
        skipUser(user, result, HOST_NOT_ALLOWED);
    }

    // The user got the same block page as the baseline. The page is protected content when the
    // unauthenticated replay gets a different kind of response. Different bytes are not
    // sufficient, because a challenge page can carry a new identifier each time.
    private static DetectionOutcome resolveBlockPage(
            DetectionOutcome outcome, HttpMessage original, AuthorizationResult result) {
        HttpMessage unauth = result.getUnauthenticatedMessage();
        if (!EnforcementDetector.SAME_BLOCK_PAGE.equals(outcome.getReasonCodes())
                || unauth == null) {
            return outcome;
        }
        ResponseClassifier.ResponseClass unauthClass = EnforcementDetector.classify(unauth);
        // A failed, throttled or challenged replay shows nothing about access.
        if (unauthClass == ResponseClassifier.ResponseClass.NETWORK_ERROR
                || unauthClass == ResponseClassifier.ResponseClass.SERVER_ERROR
                || unauthClass == ResponseClassifier.ResponseClass.RATE_LIMITED
                || unauthClass == ResponseClassifier.ResponseClass.WAF_CHALLENGE) {
            return outcome;
        }
        boolean sameStatus =
                unauth.getResponseHeader().getStatusCode()
                        == original.getResponseHeader().getStatusCode();
        // The same status and the same kind of page show no access check.
        if (sameStatus
                && (unauthClass == EnforcementDetector.classify(original)
                        || unauth.getResponseBody().toString()
                                .equals(original.getResponseBody().toString()))) {
            return outcome;
        }
        return new DetectionOutcome(
                EnforcementStatus.BYPASSED,
                DetectionOutcome.Confidence.MEDIUM,
                "SAME_CONTENT_UNAUTHENTICATED_DIFFERS");
    }

    // Compares again without the fields that change between two baseline responses.
    private static DetectionOutcome ignoreVolatileFields(
            DetectionOutcome outcome,
            HttpMessage original,
            HttpMessage replay,
            int bodySimilarityThreshold,
            List<java.util.regex.Pattern> bodyStripRegexes,
            SecondBaseline second) {
        if (!"BODY_DIFF".equals(outcome.getReasonCodes())) {
            return outcome;
        }
        HttpMessage again = second.get();
        if (again == null) {
            return outcome;
        }
        HttpMessage[] masked = VolatileFields.mask(original, again, replay);
        if (masked == null) {
            return outcome;
        }
        // The detector rules ran already on the full response. Do not run them on masked text.
        DetectionOutcome retry =
                EnforcementDetector.evaluate(masked[0], masked[1], null, false,
                        bodySimilarityThreshold, bodyStripRegexes);
        if (retry.getStatus() != EnforcementStatus.BYPASSED) {
            return outcome;
        }
        return new DetectionOutcome(
                EnforcementStatus.BYPASSED,
                DetectionOutcome.Confidence.MEDIUM,
                retry.getReasonCodes() + ",VOLATILE_FIELDS_IGNORED");
    }

    /**
     * Sends the baseline request one more time, only when necessary and only one time. It sends
     * GET and HEAD only, because a second state-changing request can damage the target.
     */
    private final class SecondBaseline {
        private final HttpSender sender;
        private final HttpMessage original;
        private final RunPolicy policy;
        private boolean done;
        private HttpMessage response;

        SecondBaseline(HttpSender sender, HttpMessage original, RunPolicy policy) {
            this.sender = sender;
            this.original = original;
            this.policy = policy;
        }

        HttpMessage get() {
            if (done) {
                return response;
            }
            done = true;
            String method = original.getRequestHeader().getMethod();
            if (!("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method))
                    || (policy != null && !policy.canSend())) {
                return null;
            }
            try {
                HttpMessage again = RequestModifier.cloneMessage(original);
                for (String name :
                        new String[] {"If-None-Match", "If-Modified-Since", "If-Range", "If-Match"}) {
                    again.getRequestHeader().setHeader(name, null);
                }
                if (policy != null) {
                    policy.waitTurn();
                }
                if (refusal(again, policy) != null) {
                    return null;
                }
                again.setUserObject(REPLAY_MARKER);
                transport.send(sender, again);
                if (policy != null) {
                    policy.recordResponse(again);
                }
                if (again.getResponseHeader().getStatusCode()
                        == original.getResponseHeader().getStatusCode()) {
                    response = again;
                }
            } catch (Exception e) {
                LOGGER.warn("Could not get a second baseline: {}", e.getMessage());
            }
            return response;
        }
    }

    // True for a failed state-changing replay that still carried a token of the original user.
    static boolean isUnreplacedTokenCase(HttpMessage original, HttpMessage replay) {
        String method = original.getRequestHeader().getMethod().toUpperCase(java.util.Locale.ROOT);
        if ("GET".equals(method) || "HEAD".equals(method) || "OPTIONS".equals(method)) {
            return false;
        }
        int code = replay.getResponseHeader().getStatusCode();
        if (code >= 200 && code < 300) {
            return false;
        }
        // Compare each token. One replaced token does not show that all tokens were replaced.
        Map<String, String> sent = DynamicTokenHelper.extractFromRequest(replay);
        return DynamicTokenHelper.extractFromRequest(original).entrySet().stream()
                .anyMatch(token -> token.getValue().equals(sent.get(token.getKey())));
    }
}
