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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.EventPublisher;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Regression tests for the ZAP mode rule, the request copy, Stop and unload. */
class ModeAndRunTest {

    @AfterEach
    void restore() {
        // Other tests run without a ZAP mode.
        ModeGuard.modeSource = () -> null;
        ModeGuard.scopeSource = url -> false;
        SessionValidator.clearCache();
    }

    private static HttpMessage message() throws Exception {
        return new HttpMessage(
                "GET https://crimsonwall.com/x HTTP/1.1\r\nHost: crimsonwall.com\r\n"
                        + "Cookie: session=CW-admin\r\n\r\n",
                new byte[0],
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
                "CW-baseline".getBytes(StandardCharsets.UTF_8));
    }

    private static AuthCredentials user(String name) {
        AuthCredentials user = new AuthCredentials(name);
        user.addHeader("Cookie", "session=CW-" + name);
        return user;
    }

    private static void reply(HttpMessage msg) {
        try {
            msg.setResponseHeader("HTTP/1.1 403 X\r\n\r\n");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        msg.setResponseBody("CW-denied");
    }

    private static AuthorizationResult run(
            AuthorizationTester tester, List<AuthCredentials> users, RunPolicy policy)
            throws Exception {
        return tester.testRequest(
                message(), users, true, List.of(), false, List.of("Cookie"), List.of(), 0, 100,
                List.of(), false, false, policy);
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    /** An extension with a fake network and one worker. */
    private static ExtensionCrimsonAutorize extension(
            AuthorizationTester tester, ExecutorService pool, String... users) throws Exception {
        CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
        options.load(new ZapXmlConfiguration());
        options.setOnlyInScope(false);
        for (String name : users) {
            options.addUser(user(name));
        }
        ExtensionCrimsonAutorize extension = new ExtensionCrimsonAutorize();
        set(extension, "options", options);
        set(extension, "tester", tester);
        set(extension, "threadPool", pool);
        return extension;
    }

    private static void await(CountDownLatch latch) {
        // Do not end on an interrupt. A blocked socket read does not end either.
        boolean interrupted = false;
        while (true) {
            try {
                if (!latch.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("latch");
                }
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private static void finish(ExecutorService pool) throws Exception {
        pool.shutdown();
        assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));
    }

    @Test
    void modeRule() {
        assertEquals("ZAP_SAFE_MODE", ModeGuard.reason(Control.Mode.safe, true));
        assertEquals("ZAP_PROTECTED_MODE", ModeGuard.reason(Control.Mode.protect, false));
        assertNull(ModeGuard.reason(Control.Mode.protect, true));
        assertNull(ModeGuard.reason(Control.Mode.standard, false));
        assertNull(ModeGuard.reason(Control.Mode.attack, false));
    }

    @Test
    void refusedModesSendNothing() throws Exception {
        for (Control.Mode mode : new Control.Mode[] {Control.Mode.safe, Control.Mode.protect}) {
            ModeGuard.modeSource = () -> mode;
            ModeGuard.scopeSource = url -> false;
            AtomicInteger sent = new AtomicInteger();
            AuthorizationTester tester =
                    new AuthorizationTester(msg -> true, (s, msg) -> sent.incrementAndGet());
            AuthorizationResult result = run(tester, List.of(user("crimson-low")), null);
            assertEquals(0, sent.get());
            assertEquals(EnforcementStatus.SKIPPED, result.getWorstStatus());
        }
    }

    @Test
    void modeChangeDuringARunStopsTheNextSend() throws Exception {
        ModeGuard.modeSource = () -> Control.Mode.standard;
        AtomicInteger sent = new AtomicInteger();
        AuthorizationTester tester =
                new AuthorizationTester(
                        msg -> true,
                        (s, msg) -> {
                            sent.incrementAndGet();
                            reply(msg);
                            ModeGuard.modeSource = () -> Control.Mode.safe;
                        });
        AuthorizationResult result = run(tester, List.of(user("crimson-low")), null);
        assertEquals(1, sent.get());
        // The unauthenticated replay was enforced. The user was not tested.
        assertEquals(EnforcementStatus.SKIPPED, result.getWorstStatus());
    }

    @Test
    void refusedValidationIsNotAnInvalidSession() throws Exception {
        ModeGuard.modeSource = () -> Control.Mode.protect;
        // The tested URL is in scope. The validation URL is not.
        ModeGuard.scopeSource = url -> !url.contains("login.crimsonwall.com");
        AuthCredentials low = user("crimson-low");
        low.setValidationEnabled(true);
        low.setValidationUrl("https://login.crimsonwall.com/me");
        low.setValidationMatchRegex("CW-name");
        assertEquals(SessionValidator.ValidationStatus.BLOCKED, SessionValidator.validateNow(low));
        assertTrue(SessionValidator.isValidSession(low, message()));
        AuthorizationTester tester = new AuthorizationTester(msg -> true, (s, msg) -> reply(msg));
        AuthorizationResult result = run(tester, List.of(low), null);
        assertNotEquals(
                EnforcementStatus.INVALID_SESSION,
                result.getUserResults().get("crimson-low").getStatus());
        assertEquals(
                "SESSION_NOT_VERIFIED",
                result.getUserResults().get("crimson-low").getReasonCodes());
    }

    @Test
    void manualSubmitIsRefusedInSafeMode() throws Exception {
        ModeGuard.modeSource = () -> Control.Mode.safe;
        ExecutorService pool = Executors.newSingleThreadExecutor();
        AtomicInteger sent = new AtomicInteger();
        ExtensionCrimsonAutorize extension =
                extension(
                        new AuthorizationTester(msg -> true, (s, msg) -> sent.incrementAndGet()),
                        pool,
                        "crimson-low");
        assertTrue(!extension.submitForTesting(message()));
        assertEquals(0, extension.testMessages(List.of(message()), 0, false, false, null));
        finish(pool);
        assertEquals(0, sent.get());
        assertEquals(1, extension.getModeSkips());
    }

    @Test
    void laterChangeOfTheLiveMessageDoesNotChangeTheBaseline() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        CountDownLatch busy = new CountDownLatch(1);
        pool.submit(() -> await(busy));
        ExtensionCrimsonAutorize extension =
                extension(
                        new AuthorizationTester(msg -> true, (s, msg) -> reply(msg)),
                        pool,
                        "crimson-low");
        HttpMessage live = message();
        assertTrue(extension.submitForTesting(live));
        live.setResponseBody("CW-injected");
        busy.countDown();
        finish(pool);
        assertEquals(
                "CW-baseline",
                extension.getResults().get(0).getOriginalMessage().getResponseBody().toString());
    }

    @Test
    void stopEndsTheRunningRequest() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        AtomicInteger sent = new AtomicInteger();
        ExtensionCrimsonAutorize[] holder = new ExtensionCrimsonAutorize[1];
        holder[0] =
                extension(
                        new AuthorizationTester(
                                msg -> true,
                                (s, msg) -> {
                                    sent.incrementAndGet();
                                    reply(msg);
                                    holder[0].stopTesting();
                                }),
                        pool,
                        "crimson-low",
                        "crimson-high");
        assertTrue(holder[0].submitForTesting(message()));
        finish(pool);
        assertEquals(1, sent.get());
        AuthorizationResult result = holder[0].getResults().get(0);
        assertEquals(
                EnforcementStatus.SKIPPED,
                result.getUserResults().get("crimson-high").getStatus());
        assertEquals(EnforcementStatus.SKIPPED, result.getWorstStatus());
    }

    @Test
    void unloadLeavesNoPublisher() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        ExtensionCrimsonAutorize extension =
                extension(
                        new AuthorizationTester(
                                msg -> true,
                                (s, msg) -> {
                                    entered.countDown();
                                    await(release);
                                    reply(msg);
                                }),
                        pool);
        assertTrue(extension.submitForTesting(message()));
        assertTrue(entered.await(10, TimeUnit.SECONDS));
        // The wait for the worker ends early.
        Thread.currentThread().interrupt();
        extension.unload();
        assertTrue(Thread.interrupted());
        release.countDown();
        finish(pool);

        // The event bus refuses a second publisher with the same name.
        EventPublisher probe = () -> "crimson.authorizer";
        assertDoesNotThrow(
                () -> ZAP.getEventBus().registerPublisher(probe, "test.completed"));
        ZAP.getEventBus().unregisterPublisher(probe);
    }
}
