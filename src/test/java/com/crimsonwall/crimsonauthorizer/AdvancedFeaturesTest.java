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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

class AdvancedFeaturesTest {

    private static HttpMessage request(
            String requestLine, String headers, String body, String responseHeader, String responseBody)
            throws Exception {
        return new HttpMessage(
                requestLine + "\r\n" + headers + "\r\n",
                body.getBytes(StandardCharsets.UTF_8),
                responseHeader,
                responseBody.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void endpointNormalisationCollapsesDynamicIds() {
        assertEquals(
                "/api/users/{id}",
                EndpointUtils.normalizePath("https://example.com/api/users/123?x=1"));
        assertEquals(
                "/api/users/{id}",
                EndpointUtils.normalizePath(
                        "https://example.com/api/users/123e4567-e89b-12d3-a456-426614174000"));
        assertEquals(
                "GET /api/users/{id}",
                EndpointUtils.endpointKey(
                        "get", "https://example.com/api/users/42#frag"));
    }

    @Test
    void dynamicTokensAreExtractedAndReplacedInHeadersQueryCookieAndBody() throws Exception {
        HttpMessage original = request(
                "POST http://example.com/submit?csrf=queryOld HTTP/1.1",
                "Host: example.com\r\nX-CSRF-Token: headerOld\r\nCookie: session=a; XSRF-TOKEN=cookieOld",
                "{\"csrfToken\":\"jsonOld\",\"x\":1}",
                "HTTP/1.1 200 OK\r\n\r\n",
                "ok");
        Map<String, String> extracted = DynamicTokenHelper.extractFromRequest(original);
        assertEquals("headerOld", extracted.get("x-csrf-token"));
        assertEquals("queryOld", extracted.get("csrf"));
        assertEquals("jsonOld", extracted.get("csrftoken"));
        assertEquals("cookieOld", extracted.get("xsrf-token"));

        HttpMessage clone = original.cloneRequest();
        Map<String, String> userTokens = Map.of(
                "x-csrf-token", "headerNew",
                "csrf", "queryNew",
                "csrftoken", "jsonNew",
                "xsrf-token", "cookieNew");
        DynamicTokenHelper.applyTokenReplacements(clone, original, userTokens);

        assertEquals("headerNew", clone.getRequestHeader().getHeader("X-CSRF-Token"));
        assertTrue(clone.getRequestHeader().getURI().toString().contains("csrf=queryNew"));
        assertTrue(clone.getRequestHeader().getHeader("Cookie").contains("XSRF-TOKEN=cookieNew"));
        assertTrue(clone.getRequestBody().toString().contains("jsonNew"));
        // Original untouched
        assertEquals("headerOld", original.getRequestHeader().getHeader("X-CSRF-Token"));
    }

    @Test
    void userHeaderTokensAreExtractedFromCookie() {
        AuthCredentials user = new AuthCredentials("user");
        user.addHeader("Cookie", "session=abc; csrf_token=userCsrf");
        Map<String, String> tokens = DynamicTokenHelper.extractFromUserHeaders(user);
        assertEquals("userCsrf", tokens.get("csrf_token"));
    }

    @Test
    void resultsPersistenceRoundTripsMessagesVerdictAndNotes() throws Exception {
        HttpMessage original = request(
                "GET http://example.com/admin HTTP/1.1",
                "Host: example.com\r\nCookie: admin=1",
                "",
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
                "secret");
        AuthorizationResult result = new AuthorizationResult(
                7, "GET", "http://example.com/admin", original, 6);
        result.setTimestamp(123456789L);
        result.setManualVerdict(AuthorizationResult.ReviewVerdict.CONFIRMED);
        result.setNotes("Confirmed IDOR");
        HttpMessage modified = request(
                "GET http://example.com/admin HTTP/1.1",
                "Host: example.com\r\nCookie: user=1",
                "",
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
                "secret");
        result.addUserResult(new AuthorizationResult.UserTestResult(
                "low", modified, EnforcementStatus.BYPASSED, 6, 200));
        result.setUnauthenticatedStatus(EnforcementStatus.ENFORCED);

        File file = Files.createTempFile("crimson-results", ".json").toFile();
        file.deleteOnExit();
        ResultsPersistenceService.save(Collections.singletonList(result), file);
        List<AuthorizationResult> loaded = ResultsPersistenceService.load(file);

        assertEquals(1, loaded.size());
        AuthorizationResult r = loaded.get(0);
        assertEquals(7, r.getId());
        assertEquals(123456789L, r.getTimestamp());
        assertEquals(AuthorizationResult.ReviewVerdict.CONFIRMED, r.getManualVerdict());
        assertEquals("Confirmed IDOR", r.getNotes());
        assertEquals("secret", r.getOriginalMessage().getResponseBody().toString());
        assertEquals("low", r.getUserResults().keySet().iterator().next());
        assertNotNull(r.getUserResults().get("low").getModifiedMessage());
        assertEquals(EnforcementStatus.BYPASSED, r.getUserResults().get("low").getStatus());
        assertEquals(EnforcementStatus.ENFORCED, r.getUnauthenticatedStatus());
    }
}
