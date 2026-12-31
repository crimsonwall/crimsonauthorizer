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

import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Regression tests for the second review. */
class SecondReviewTest {

    private static HttpMessage message(String method, String url, String body) throws Exception {
        return new HttpMessage(
                method + " " + url + " HTTP/1.1\r\nHost: crimsonwall.com\r\n"
                        + "Cookie: session=CW-admin\r\n\r\n",
                new byte[0],
                "HTTP/1.1 200 OK\r\n\r\n",
                body.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean has(HttpMessage msg, String value) {
        String cookie = msg.getRequestHeader().getHeader("Cookie");
        return cookie != null && cookie.contains(value);
    }

    private static boolean anonymous(HttpMessage msg) {
        return msg.getRequestHeader().getHeader("Cookie") == null;
    }

    /** Runs a test with a fake server. The function gives status and body of each replay. */
    private static AuthorizationResult run(
            HttpMessage original, Function<HttpMessage, Object[]> server) {
        AuthorizationTester tester =
                new AuthorizationTester(
                        msg -> true,
                        (sender, msg) -> {
                            Object[] reply = server.apply(msg);
                            msg.setResponseHeader("HTTP/1.1 " + reply[0] + " X\r\n\r\n");
                            msg.setResponseBody((String) reply[1]);
                        });
        AuthCredentials user = new AuthCredentials("crimson-low");
        user.addHeader("Cookie", "session=CW-low");
        return tester.testRequest(
                original, List.of(user), true, List.of(), false, List.of("Cookie"), List.of(), 0,
                100, TokenStripper.getComparisonPatterns(), true, false, null);
    }

    private static EnforcementStatus user(AuthorizationResult result) {
        return result.getUserResults().get("crimson-low").getStatus();
    }

    // The admin gets "first" and then "second". The low user gets "low".
    private static EnforcementStatus liveData(String first, String second, String low)
            throws Exception {
        return user(run(
                message("GET", "https://crimsonwall.com/x", first),
                m -> anonymous(m)
                        ? new Object[] {401, "no"}
                        : new Object[] {200, has(m, "CW-low") ? low : second}));
    }

    @Test
    void liveDataIsNotMasked() throws Exception {
        assertEquals(EnforcementStatus.UNDETERMINED, liveData(
                "{\"revenue\":100,\"users\":5}",
                "{\"revenue\":101,\"users\":6}",
                "{\"revenue\":0,\"users\":0}"));
        assertEquals(EnforcementStatus.UNDETERMINED, liveData(
                "{\"title\":\"CW-report\",\"period\":\"2026\",\"revenue\":100}",
                "{\"title\":\"CW-report\",\"period\":\"2026\",\"revenue\":101}",
                "{\"title\":\"CW-report\",\"period\":\"2026\",\"revenue\":0}"));
        assertEquals(EnforcementStatus.UNDETERMINED, liveData(
                "{\"ticket\":\"CW-a1b2c3d4\"}",
                "{\"ticket\":\"CW-e5f6a7b8\"}",
                "{\"ticket\":\"CW-c9d0e1f2\"}"));
        String page = "<html>\n<h1>CW report of the company, all regions</h1>\n"
                + "<p>This page holds the current totals for the administrators.</p>\n"
                + "<td>Total %s</td>\n</html>";
        assertEquals(EnforcementStatus.UNDETERMINED, liveData(
                String.format(page, 100), String.format(page, 101), String.format(page, 0)));
    }

    @Test
    void generatedValuesAreStillMasked() throws Exception {
        assertEquals(EnforcementStatus.BYPASSED, liveData(
                "{\"owner\":\"CW-admin\",\"took\":12}",
                "{\"owner\":\"CW-admin\",\"took\":15}",
                "{\"owner\":\"CW-admin\",\"took\":9}"));
        assertEquals(EnforcementStatus.BYPASSED, liveData(
                "{\"owner\":\"CW-admin\",\"ref\":\"CW-a1b2c3d4\"}",
                "{\"owner\":\"CW-admin\",\"ref\":\"CW-e5f6a7b8\"}",
                "{\"owner\":\"CW-admin\",\"ref\":\"CW-c9d0e1f2\"}"));
        String page = "<html>\n<h1>CW report of the company, all regions</h1>\n"
                + "<p>This page holds the current totals for the administrators.</p>\n"
                + "<i>at %s</i>\n</html>";
        assertEquals(EnforcementStatus.BYPASSED, liveData(
                String.format(page, "10:00:01"),
                String.format(page, "10:00:02"),
                String.format(page, "10:00:03")));
    }

    @Test
    void recordNumbersAreNotRemoved() throws Exception {
        AuthorizationResult result = run(
                message("POST", "https://crimsonwall.com/x",
                        "{\"request_id\":17,\"status\":\"pending\"}"),
                m -> new Object[] {200, "{\"request_id\":23,\"status\":\"pending\"}"});
        assertEquals(EnforcementStatus.UNDETERMINED, user(result));
        AuthorizationResult trace = run(
                message("POST", "https://crimsonwall.com/x",
                        "{\"trace_id\":\"11111111-2222-3333-4444-555555555555\",\"a\":1}"),
                m -> new Object[] {
                    200, "{\"trace_id\":\"99999999-2222-3333-4444-555555555555\",\"a\":1}"
                });
        assertEquals(EnforcementStatus.BYPASSED, user(trace));
    }

    @Test
    void openFormPageWithASignOutLinkIsReported() throws Exception {
        String form = "<a href=\"/logout\">Out</a><label>Login name</label>"
                + "<input type=\"password\">";
        AuthorizationResult result = run(
                message("GET", "https://crimsonwall.com/admin/users/new", form),
                m -> new Object[] {200, form});
        assertEquals(EnforcementStatus.BYPASSED, user(result));
        assertEquals(EnforcementStatus.BYPASSED, result.getUnauthenticatedStatus());
        String captcha = "<form action=\"/sign-out\"></form><p>captcha settings</p>";
        assertEquals(EnforcementStatus.BYPASSED, user(run(
                message("GET", "https://crimsonwall.com/x", captcha),
                m -> new Object[] {200, captcha})));
        // The word without a link stays undetermined.
        String words = "<p>logout</p><label>Login</label><input type=\"password\">";
        assertEquals(EnforcementStatus.UNDETERMINED, user(run(
                message("GET", "https://crimsonwall.com/x", words),
                m -> new Object[] {200, words})));
    }

    @Test
    void challengeWithANewIdentifierIsNotABypass() throws Exception {
        String page = "<p>Please solve the captcha</p><i>CW-ray-1</i>";
        HttpMessage original = message("GET", "https://crimsonwall.com/x", page);
        for (int status : new int[] {200, 403}) {
            AuthorizationResult result = run(original,
                    m -> anonymous(m)
                            ? new Object[] {status, page.replace("ray-1", "ray-2")}
                            : new Object[] {200, page});
            assertEquals(EnforcementStatus.UNDETERMINED, user(result), "status " + status);
        }
        AuthorizationResult redirected = run(original,
                m -> anonymous(m) ? new Object[] {302, ""} : new Object[] {200, page});
        assertEquals(EnforcementStatus.BYPASSED, user(redirected));
    }

    private static Object get(Object target, String name) throws Exception {
        Field field = ExtensionCrimsonAutorize.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = ExtensionCrimsonAutorize.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static ExtensionCrimsonAutorize extension(
            CrimsonAutorizeOptions options, ExecutorService pool) throws Exception {
        options.load(new ZapXmlConfiguration());
        ExtensionCrimsonAutorize extension = new ExtensionCrimsonAutorize();
        set(extension, "options", options);
        set(extension, "threadPool", pool);
        return extension;
    }

    @Test
    void fullTestDoesNotStartWithoutAScope() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            ExtensionCrimsonAutorize extension = extension(new CrimsonAutorizeOptions(), pool);
            assertEquals(0, extension.testMessages(
                    List.of(message("GET", "https://crimsonwall.com/x", "a")), 0, true, true,
                    null));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void droppedRequestIsNotRecordedAsTested() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
            ExtensionCrimsonAutorize extension = extension(options, pool);
            options.setOnlyInScope(false);
            set(extension, "active", true);
            ((AtomicLong) get(extension, "queuedBytes"))
                    .set(ExtensionCrimsonAutorize.MAX_QUEUED_BYTES);
            extension.onHttpResponseReceive(
                    message("GET", "https://crimsonwall.com/x", "a"),
                    HttpSender.PROXY_INITIATOR, null);
            assertEquals(1, extension.getDroppedRequests());
            assertEquals(0, ((Map<?, ?>) get(extension, "seenSignatures")).size());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void destructiveSkipsAreCounted() throws Exception {
        CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
        ExtensionCrimsonAutorize extension = extension(options, null);
        options.setOnlyInScope(false);
        set(extension, "active", true);
        extension.onHttpResponseReceive(
                message("GET", "https://crimsonwall.com/search?q=remove", "a"),
                HttpSender.PROXY_INITIATOR, null);
        assertEquals(1, ((AtomicInteger) get(extension, "destructiveSkips")).get());
        extension.clearResults();
        assertEquals(0, extension.getDestructiveSkips());
    }

    @Test
    void hostEditWaitsForTheCredentialsLock() throws Exception {
        AuthCredentials user = new AuthCredentials("crimson-low");
        Thread edit = new Thread(() -> user.copyFrom(new AuthCredentials("crimson-low")));
        synchronized (user) {
            edit.start();
            edit.join(500);
            assertEquals(Thread.State.BLOCKED, edit.getState());
        }
        edit.join();
    }
}
