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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

class ModelAndReplayTest {

    private static HttpMessage request(String requestLine, String headers, String body) throws Exception {
        String raw = requestLine + "\r\n" + headers + "\r\n" + body;
        return new HttpMessage(
                raw,
                body.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                "HTTP/1.1 200 OK\r\n\r\n",
                "ok".getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    @Test
    void authCredentialsCopyIsDeepAndIndependent() {
        AuthCredentials original = new AuthCredentials("user1");
        original.addHeader("Cookie", "a=b");
        original.addDetectorRule(new EnforcementDetectorRule(
                EnforcementDetectorRule.RuleType.BODY_CONTAINS, "denied", true));
        original.addMatchReplaceRule(new MatchReplaceRule(
                MatchReplaceRule.ApplyTarget.BODY_SIMPLE, "a", "b", true));

        AuthCredentials copy = new AuthCredentials(original);
        copy.setUserName("user2");
        copy.removeHeader("Cookie");

        assertEquals("user1", original.getUserName());
        assertEquals(1, original.getHeaders().size());
        assertEquals(1, original.getDetectorRules().size());
        assertEquals(1, original.getMatchReplaceRules().size());
        assertEquals(0, copy.getHeaders().size());
    }

    @Test
    void worstStatusSurfacesInvalidSessionOverEnforced() {
        AuthorizationResult result = new AuthorizationResult(
                1, "GET", "http://example.com", null, 0);
        result.addUserResult(new AuthorizationResult.UserTestResult(
                "a", null, EnforcementStatus.ENFORCED));
        result.addUserResult(new AuthorizationResult.UserTestResult(
                "b", null, EnforcementStatus.INVALID_SESSION));
        assertEquals(EnforcementStatus.INVALID_SESSION, result.getWorstStatus());
        result.addUserResult(new AuthorizationResult.UserTestResult(
                "c", null, EnforcementStatus.BYPASSED));
        assertEquals(EnforcementStatus.BYPASSED, result.getWorstStatus());
    }

    @Test
    void userRequestStripsAndInjectsCredentials() throws Exception {
        HttpMessage original = request(
                "GET http://example.com/private HTTP/1.1",
                "Host: example.com\r\nCookie: admin=1\r\nX-Custom: keep",
                "");
        AuthCredentials user = new AuthCredentials("low");
        user.addHeader("Cookie", "low=2");

        HttpMessage created = RequestModifier.createUserRequest(
                original,
                user,
                Collections.emptyList(),
                Arrays.asList("Cookie"),
                null,
                0);
        assertNotNull(created);
        assertEquals("low=2", created.getRequestHeader().getHeader("Cookie"));
        assertEquals("keep", created.getRequestHeader().getHeader("X-Custom"));
        // Original must not be mutated
        assertEquals("admin=1", original.getRequestHeader().getHeader("Cookie"));
    }

    @Test
    void userRequestSkippedWhenRequiredHeaderMissing() throws Exception {
        HttpMessage original = request(
                "GET http://example.com/private HTTP/1.1",
                "Host: example.com",
                "");
        AuthCredentials user = new AuthCredentials("low");
        user.addHeader("Authorization", "Bearer abc");
        HttpMessage created = RequestModifier.createUserRequest(
                original, user, Collections.emptyList(), Collections.emptyList(), null, 0);
        assertNull(created);
    }

    @Test
    void headerRegexRuleRemovesHeaderInsteadOfLeavingIt() throws Exception {
        HttpMessage original = request(
                "GET http://example.com/ HTTP/1.1",
                "Host: example.com\r\nX-Remove: secret\r\nX-Keep: yes",
                "");
        AuthCredentials user = new AuthCredentials("low");
        user.addHeader("Cookie", "low=2");
        original.getRequestHeader().setHeader("Cookie", "admin=1");
        original.getRequestHeader().setHeader("X-Keep", "yes");

        MatchReplaceRule rule = new MatchReplaceRule(
                MatchReplaceRule.ApplyTarget.HEADERS_SIMPLE,
                "X-Remove: secret\r\n",
                "",
                true);
        HttpMessage created = RequestModifier.createUserRequest(
                original,
                user,
                Collections.singletonList(rule),
                Collections.singletonList("Cookie"),
                null,
                0);
        assertNotNull(created);
        assertNull(created.getRequestHeader().getHeader("X-Remove"));
        assertEquals("yes", created.getRequestHeader().getHeader("X-Keep"));
    }

    @Test
    void tokenStripperRemovesUuids() {
        String input = "id=123e4567-e89b-12d3-a456-426614174000";
        String stripped = TokenStripper.stripTokens(input);
        assertTrue(!stripped.contains("123e4567"));
    }
}
