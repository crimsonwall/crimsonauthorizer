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
import java.util.List;
import java.util.regex.Pattern;
import org.apache.commons.codec.digest.DigestUtils;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Generates unique signatures for HTTP requests to support deduplication.
 *
 * <p>Signatures are based on method, URL, and optionally request body content.
 * This allows the extension to skip re-testing identical requests that SPAs
 * fire repeatedly (e.g., polling endpoints).
 */
public final class RequestSignature {

    private RequestSignature() {
        // Utility class
    }

    /**
     * Generates a signature for an HTTP request.
     *
     * @param message The HTTP message to signature
     * @param includeBody Whether to include request body hash in the signature
     * @param stripRegexes Optional list of regex patterns to strip from body before hashing
     * @return A unique signature string for this request
     */
    public static String generateSignature(
            HttpMessage message, boolean includeBody, List<Pattern> stripRegexes) {

        if (message == null || message.getRequestHeader() == null) {
            return "";
        }

        StringBuilder signature = new StringBuilder();

        // Method
        String method = message.getRequestHeader().getMethod();
        signature.append(method != null ? method : "GET").append(" ");

        // URL (preserve query string for GET requests as different IDs are different endpoints)
        String url = message.getRequestHeader().getURI() != null
                ? message.getRequestHeader().getURI().toString()
                : "";
        signature.append(url);

        // Optional body hash
        if (includeBody && message.getRequestBody() != null) {
            String body = message.getRequestBody().toString();
            if (stripRegexes != null && !stripRegexes.isEmpty()) {
                body = stripBodyContent(body, stripRegexes);
            }
            String bodyHash = DigestUtils.md5Hex(body.getBytes(StandardCharsets.UTF_8));
            signature.append("|").append(bodyHash);
        }

        return signature.toString();
    }

    /**
     * Strips content from request body using regex patterns before hashing.
     * This is useful for ignoring dynamic values like CSRF tokens in deduplication.
     *
     * @param body The body content
     * @param stripRegexes List of regex patterns to strip
     * @return Body content with patterns removed
     */
    private static String stripBodyContent(String body, List<Pattern> stripRegexes) {
        if (body == null || body.isEmpty()) {
            return body;
        }

        String result = body;
        for (Pattern pattern : stripRegexes) {
            if (pattern != null) {
                result = pattern.matcher(result).replaceAll("");
            }
        }
        return result;
    }
}
