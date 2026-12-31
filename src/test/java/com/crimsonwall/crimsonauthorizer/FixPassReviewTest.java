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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

/** Regression tests for the review of the first fix pass. */
class FixPassReviewTest {

    private static HttpMessage message(String method, String url, String cookie, String body)
            throws Exception {
        String host = new java.net.URI(url).getHost();
        return new HttpMessage(
                method + " " + url + " HTTP/1.1\r\nHost: " + host + "\r\n"
                        + (cookie == null ? "" : "Cookie: " + cookie + "\r\n") + "\r\n",
                new byte[0],
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                body.getBytes(StandardCharsets.UTF_8));
    }

    private static void respond(HttpMessage msg, int status, String body) {
        try {
            msg.setResponseHeader("HTTP/1.1 " + status + " X\r\n\r\n");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        msg.setResponseBody(body);
    }

    /** Runs a test with a fake server. The function sets the response of each replay. */
    private static AuthorizationResult run(
            HttpMessage original,
            AuthCredentials user,
            boolean unauth,
            Function<HttpMessage, int[]> status,
            Function<HttpMessage, String> body) {
        AuthorizationTester tester =
                new AuthorizationTester(
                        msg -> true,
                        (sender, msg) -> respond(msg, status.apply(msg)[0], body.apply(msg)));
        List<AuthCredentials> users = new ArrayList<>();
        if (user != null) {
            users.add(user);
        }
        return tester.testRequest(
                original, users, unauth, List.of(), false, List.of("Cookie"), List.of(), 0, 100,
                TokenStripper.getComparisonPatterns(), true, false, null);
    }

    private static AuthCredentials lowUser() {
        AuthCredentials user = new AuthCredentials("crimson-low");
        user.addHeader("Cookie", "session=CW-low");
        return user;
    }

    private static Function<HttpMessage, int[]> always(int status) {
        return msg -> new int[] {status};
    }

    private static boolean isLow(HttpMessage msg) {
        String cookie = msg.getRequestHeader().getHeader("Cookie");
        return cookie != null && cookie.contains("CW-low");
    }

    @Test
    void userDoesNotBindToAHostWithoutItsHeader() throws Exception {
        AuthCredentials user = lowUser();
        run(message("GET", "https://www.crimsonwall.com/", null, "a"), user, false,
                always(200), m -> "a");
        assertTrue(user.getAllowedHosts().isEmpty());
        run(message("GET", "https://api.crimsonwall.com/x", "session=CW-admin", "a"), user,
                false, always(200), m -> "a");
        assertEquals(Set.of("api.crimsonwall.com"), user.getAllowedHosts());
    }

    @Test
    void headerEditKeepsTheBindingAndTheTesterCanAddHosts() {
        AuthCredentials user = lowUser();
        user.addAllowedHost("www.crimsonwall.com");
        AuthCredentials edit = new AuthCredentials(user);
        edit.clearHeaders();
        edit.addHeader("Cookie", "session=CW-new");
        user.copyFrom(edit);
        assertFalse(user.bindToHost("login.crimsonwall.com", true));
        user.setAllowedHosts("https://api.crimsonwall.com:8443/x, www.crimsonwall.com");
        assertEquals(
                Set.of("api.crimsonwall.com", "www.crimsonwall.com"), user.getAllowedHosts());
    }

    @Test
    void rowWithOnlySkippedUsersIsNotEnforced() {
        AuthorizationResult result =
                new AuthorizationResult(1, "GET", "https://crimsonwall.com/x", null, 0);
        result.setUnauthenticatedStatus(EnforcementStatus.ENFORCED);
        result.addUserResult(new AuthorizationResult.UserTestResult(
                "crimson-low", null, EnforcementStatus.SKIPPED));
        assertEquals(EnforcementStatus.SKIPPED, result.getWorstStatus());
        result.setUnauthenticatedStatus(EnforcementStatus.BYPASSED);
        assertEquals(EnforcementStatus.BYPASSED, result.getWorstStatus());
    }

    @Test
    void usersWithoutHostAreReportedWhenNothingIsTrusted() {
        List<AuthCredentials> users = List.of(lowUser());
        assertEquals(
                List.of("crimson-low"),
                ExtensionCrimsonAutorize.usersWithoutHost(users, false));
        assertTrue(ExtensionCrimsonAutorize.usersWithoutHost(users, true).isEmpty());
    }

    @Test
    void destructiveWordsInsideNamesAreNotReplayed() {
        for (String path :
                new String[] {
                    "/api/deleteUser/5",
                    "/user/delete_account",
                    "/deleteUser.do?id=1",
                    "/act?action=deleteUser",
                    "/api/removeItem?id=2",
                    "/tokens/revokeAll",
                    "/items?delete=5",
                    "/act?do=CW%5Fdelete"
                }) {
            assertEquals(
                    EndpointRisk.Risk.DESTRUCTIVE,
                    EndpointRisk.classify("GET", "https://crimsonwall.com" + path),
                    path);
        }
        assertEquals(
                EndpointRisk.Risk.READ,
                EndpointRisk.classify("GET", "https://crimsonwall.com/api/deleted-items"));
    }

    @Test
    void requestIdDoesNotHideABypass() throws Exception {
        HttpMessage original = message("POST", "https://crimsonwall.com/x", "s=CW-admin",
                "{\"data\":1,\"requestId\":\"CW-7f3a9c21d4e8b605\",\"timestamp\":1}");
        AuthorizationResult result = run(original, lowUser(), false, always(200),
                m -> "{\"data\":1,\"requestId\":\"CW-91be44a0c7d2f318\",\"timestamp\":2}");
        assertEquals(EnforcementStatus.BYPASSED,
                result.getUserResults().get("crimson-low").getStatus());
    }

    @Test
    void fieldThatChangesBetweenBaselinesIsIgnored() throws Exception {
        HttpMessage original = message("GET", "https://crimsonwall.com/x", "s=CW-admin",
                "{\"owner\":\"CW-admin\",\"served\":\"CW-1\"}");
        AuthorizationResult same = run(original, lowUser(), false, always(200),
                m -> "{\"owner\":\"CW-admin\",\"served\":\""
                        + (isLow(m) ? "CW-3" : "CW-2") + "\"}");
        assertEquals(EnforcementStatus.BYPASSED,
                same.getUserResults().get("crimson-low").getStatus());
        AuthorizationResult other = run(original, lowUser(), false, always(200),
                m -> "{\"owner\":\"" + (isLow(m) ? "CW-low" : "CW-admin")
                        + "\",\"served\":\"CW-2\"}");
        assertEquals(EnforcementStatus.UNDETERMINED,
                other.getUserResults().get("crimson-low").getStatus());
    }

    @Test
    void otherTokenNameGivesNoEnforcedVerdict() throws Exception {
        HttpMessage original = new HttpMessage(
                "POST https://crimsonwall.com/x HTTP/1.1\r\nHost: crimsonwall.com\r\n"
                        + "Cookie: XSRF-TOKEN=CW-admin\r\nX-XSRF-TOKEN: CW-admin\r\n\r\n",
                new byte[0],
                "HTTP/1.1 200 OK\r\n\r\n",
                "ok".getBytes(StandardCharsets.UTF_8));
        AuthCredentials user = new AuthCredentials("crimson-low");
        user.addHeader("Cookie", "XSRF-TOKEN=CW-low");
        AuthorizationResult result = run(original, user, false, always(403), m -> "bad token");
        assertEquals("CSRF_TOKEN_NOT_REPLACED",
                result.getUserResults().get("crimson-low").getReasonCodes());
    }

    @Test
    void sameBlockPageNeedsADifferentUnauthenticatedReply() throws Exception {
        String page = "<p>Please solve the captcha</p>";
        HttpMessage original =
                message("GET", "https://crimsonwall.com/x", "session=CW-admin", page);
        AuthorizationResult staticPage =
                run(original, lowUser(), true, always(200), m -> page);
        assertEquals(EnforcementStatus.UNDETERMINED,
                staticPage.getUserResults().get("crimson-low").getStatus());
        assertEquals(EnforcementStatus.UNDETERMINED, staticPage.getUnauthenticatedStatus());
        AuthorizationResult protectedPage = run(original, lowUser(), true,
                m -> new int[] {m.getRequestHeader().getHeader("Cookie") == null ? 401 : 200},
                m -> m.getRequestHeader().getHeader("Cookie") == null ? "no" : page);
        assertEquals(EnforcementStatus.BYPASSED,
                protectedPage.getUserResults().get("crimson-low").getStatus());
    }

    @Test
    void scopeFilterStaysClosedWithoutAScope() {
        assertFalse(ExtensionCrimsonAutorize.passesScope(true, false, false, false));
        assertTrue(ExtensionCrimsonAutorize.passesScope(true, false, false, true));
        assertTrue(ExtensionCrimsonAutorize.passesScope(false, false, false, false));
        assertFalse(ExtensionCrimsonAutorize.passesScope(true, true, false, true));
    }

    @Test
    void queueHasAByteLimit() {
        AtomicLong total = new AtomicLong();
        assertTrue(ExtensionCrimsonAutorize.reserveBytes(total, 20, 10));
        assertFalse(ExtensionCrimsonAutorize.reserveBytes(total, 1, 10));
        assertEquals(20, total.get());
    }
}
