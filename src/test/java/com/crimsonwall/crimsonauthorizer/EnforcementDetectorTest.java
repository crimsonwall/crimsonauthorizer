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

import java.util.Collections;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

class EnforcementDetectorTest {

    private static HttpMessage message(String responseStatus, String responseBody) throws Exception {
        String request = "GET http://example.com/test HTTP/1.1\r\nHost: example.com\r\n\r\n";
        String response = "HTTP/1.1 " + responseStatus + "\r\nContent-Type: text/plain\r\n\r\n";
        return new HttpMessage(
                request,
                new byte[0],
                response,
                responseBody.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static EnforcementStatus detect(HttpMessage original, HttpMessage test) {
        return EnforcementDetector.detect(
                original,
                test,
                Collections.emptyList(),
                false,
                100,
                Collections.emptyList());
    }

    @Test
    void differentSuccessAndForbiddenIsEnforced() throws Exception {
        assertEquals(
                EnforcementStatus.ENFORCED,
                detect(message("200 OK", "secret"), message("403 Forbidden", "denied")));
    }

    @Test
    void identicalSuccessfulBodiesAreBypassed() throws Exception {
        assertEquals(
                EnforcementStatus.BYPASSED,
                detect(message("200 OK", "same"), message("200 OK", "same")));
    }

    @Test
    void differingBodiesAreUndetermined() throws Exception {
        assertEquals(
                EnforcementStatus.UNDETERMINED,
                detect(message("200 OK", "admin data"), message("200 OK", "login page")));
    }

    @Test
    void noContentIsUndeterminedByDefault() throws Exception {
        assertEquals(
                EnforcementStatus.UNDETERMINED,
                detect(message("204 No Content", ""), message("204 No Content", "")));
    }

    @Test
    void serverErrorsAreUndetermined() throws Exception {
        assertEquals(
                EnforcementStatus.UNDETERMINED,
                detect(message("200 OK", "ok"), message("500 Internal Server Error", "boom")));
        assertEquals(
                EnforcementStatus.UNDETERMINED,
                detect(message("500 Internal Server Error", "boom"), message("500 Internal Server Error", "boom")));
    }

    @Test
    void transportFailureIsUndetermined() throws Exception {
        HttpMessage failed = new HttpMessage();
        assertEquals(EnforcementStatus.UNDETERMINED, detect(message("200 OK", "ok"), failed));
    }

    @Test
    void redirectWithDifferentLocationIsEnforced() throws Exception {
        HttpMessage original = new HttpMessage(
                "GET http://example.com/test HTTP/1.1\r\nHost: example.com\r\n\r\n",
                new byte[0],
                "HTTP/1.1 302 Found\r\nLocation: /admin\r\n\r\n",
                new byte[0]);
        HttpMessage test = new HttpMessage(
                "GET http://example.com/test HTTP/1.1\r\nHost: example.com\r\n\r\n",
                new byte[0],
                "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n",
                new byte[0]);
        assertEquals(EnforcementStatus.ENFORCED, detect(original, test));
    }

    @Test
    void statusCodeRuleUsesExactEquality() throws Exception {
        EnforcementDetectorRule rule = new EnforcementDetectorRule(
                EnforcementDetectorRule.RuleType.STATUS_CODE_EQUALS, "20", true);
        HttpMessage original = message("200 OK", "ok");
        HttpMessage test = message("200 OK", "ok");
        // "20" must not match status 200 as if it were a prefix.
        assertEquals(
                EnforcementStatus.BYPASSED,
                EnforcementDetector.detect(original, test, Collections.singletonList(rule), false, 100, Collections.emptyList()));
    }
}
