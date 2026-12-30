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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.model.Context;

/** Regression tests for the review findings. */
class ReviewFixTest {

    private static HttpMessage message(String url, int status, String body) throws Exception {
        return new HttpMessage(
                "GET " + url + " HTTP/1.1\r\nHost: crimsonwall.com\r\nCookie: session=CW-admin\r\n\r\n",
                new byte[0],
                "HTTP/1.1 " + status + " X\r\nContent-Type: application/json\r\n\r\n",
                body.getBytes(StandardCharsets.UTF_8));
    }

    private static HttpMessage userRequest(AuthCredentials user, HttpMessage original) {
        return RequestModifier.createUserRequest(
                original, user, Collections.emptyList(), Collections.emptyList(), null, 0);
    }

    @Test
    void credentialsAreNotSentToAnotherHost() throws Exception {
        AuthCredentials user = new AuthCredentials("crimson-low");
        user.addHeader("Cookie", "session=CW-low");
        assertTrue(user.bindToHost("a.crimsonwall.com", true));
        assertFalse(user.bindToHost("b.crimsonwall.com", true));
        assertNull(userRequest(user, message("https://b.crimsonwall.com/x", 200, "")));
        assertNotNull(userRequest(user, message("https://a.crimsonwall.com/x", 200, "")));
    }

    @Test
    void unboundUserDoesNotBindToAnUntrustedHost() {
        AuthCredentials user = new AuthCredentials("crimson-low");
        assertFalse(user.bindToHost("tracker.crimsonwall.com", false));
        assertTrue(user.getAllowedHosts().isEmpty());
    }

    @Test
    void sessionChangeRemovesUsersAndResults() throws Exception {
        ExtensionCrimsonAutorize ext = new ExtensionCrimsonAutorize();
        CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
        Field field = ExtensionCrimsonAutorize.class.getDeclaredField("options");
        field.setAccessible(true);
        field.set(ext, options);
        ext.onSessionChanged(1);
        options.addUser(new AuthCredentials("crimson-low"));
        ext.startTesting();
        // A save of the same session keeps the state.
        ext.onSessionChanged(1);
        assertEquals(1, ext.getUsers().size());
        assertTrue(ext.isActive());
        ext.onSessionChanged(2);
        assertTrue(ext.getUsers().isEmpty());
        assertFalse(ext.isActive());
    }

    @Test
    void contextWithoutIncludeRuleIsNotAScope() {
        Context context = new Context(null, 1);
        assertFalse(ScopeUtils.hasIncludeScope(List.of(context)));
        context.addIncludeInContextRegex("https://crimsonwall\\.com/.*");
        assertTrue(ScopeUtils.hasIncludeScope(List.of(context)));
    }

    @Test
    void notModifiedBaselineIsNotEnforced() throws Exception {
        DetectionOutcome outcome =
                EnforcementDetector.evaluate(
                        message("https://crimsonwall.com/x", 304, ""),
                        message("https://crimsonwall.com/x", 200, "CW-secret"),
                        null,
                        false,
                        100,
                        TokenStripper.getComparisonPatterns());
        assertEquals(EnforcementStatus.UNDETERMINED, outcome.getStatus());
    }

    @Test
    void differentIdentifiersAreNotABypass() throws Exception {
        String admin = "[{\"id\":\"11111111-1111-1111-1111-111111111111\",\"created\":\"2026-01-01T10:00:00Z\"}]";
        String low = "[{\"id\":\"22222222-2222-2222-2222-222222222222\",\"created\":\"2026-02-02T11:00:00Z\"}]";
        DetectionOutcome outcome =
                EnforcementDetector.evaluate(
                        message("https://crimsonwall.com/x", 200, admin),
                        message("https://crimsonwall.com/x", 200, low),
                        null,
                        false,
                        100,
                        new ArrayList<>(TokenStripper.getComparisonPatterns()));
        assertEquals(EnforcementStatus.UNDETERMINED, outcome.getStatus());
    }

    @Test
    void readOfPaymentsIsNotDestructive() {
        assertEquals(
                EndpointRisk.Risk.READ,
                EndpointRisk.classify("GET", "https://payments.crimsonwall.com/api/payments/1"));
        assertEquals(
                EndpointRisk.Risk.DESTRUCTIVE,
                EndpointRisk.classify("GET", "https://crimsonwall.com/user/1/delete"));
    }
}
