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

import java.util.Locale;
import org.parosproxy.paros.network.HttpMessage;

/** Classifies HTTP responses into coarse semantic classes for authorization verdicts. */
public final class ResponseClassifier {

    public enum ResponseClass {
        SUCCESS,
        DENIED,
        NOT_FOUND,
        AUTH_REQUIRED,
        LOGIN_PAGE,
        RATE_LIMITED,
        WAF_CHALLENGE,
        SERVER_ERROR,
        NETWORK_ERROR,
        REDIRECT,
        NO_CONTENT,
        OTHER
    }

    private ResponseClassifier() {
        // Utility class
    }

    public static ResponseClass classify(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader() == null) {
            return ResponseClass.NETWORK_ERROR;
        }
        int status = msg.getResponseHeader().getStatusCode();
        if (status <= 0) {
            return ResponseClass.NETWORK_ERROR;
        }
        if (status == 204) {
            return ResponseClass.NO_CONTENT;
        }
        if (status == 429) {
            return ResponseClass.RATE_LIMITED;
        }
        if (status == 401) {
            return ResponseClass.AUTH_REQUIRED;
        }
        if (status == 403) {
            if (looksLikeWafOrChallenge(msg)) {
                return ResponseClass.WAF_CHALLENGE;
            }
            return ResponseClass.DENIED;
        }
        if (status == 404 || status == 410) {
            return ResponseClass.NOT_FOUND;
        }
        if (status >= 500) {
            return ResponseClass.SERVER_ERROR;
        }
        if (status >= 300 && status < 400) {
            String location = msg.getResponseHeader().getHeader("Location");
            if (location != null && isLoginUrl(location)) {
                return ResponseClass.LOGIN_PAGE;
            }
            return ResponseClass.REDIRECT;
        }
        if (status >= 200 && status < 300) {
            if (looksLikeWafOrChallenge(msg)) {
                return ResponseClass.WAF_CHALLENGE;
            }
            if (looksLikeLoginPage(msg)) {
                return ResponseClass.LOGIN_PAGE;
            }
            return ResponseClass.SUCCESS;
        }
        return ResponseClass.OTHER;
    }

    public static boolean looksLikeLoginPage(HttpMessage msg) {
        if (msg == null || msg.getResponseBody() == null) {
            return false;
        }
        String body = msg.getResponseBody().toString();
        if (body.length() > 200_000) {
            body = body.substring(0, 200_000);
        }
        String lower = body.toLowerCase(Locale.ROOT);
        boolean passwordField = lower.contains("type=\"password\"")
                || lower.contains("type='password'")
                || lower.contains("type=password");
        boolean loginText = lower.contains("sign in")
                || lower.contains("log in")
                || lower.contains("login")
                || lower.contains("signin");
        return passwordField && loginText;
    }

    public static boolean looksLikeWafOrChallenge(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader() == null) {
            return false;
        }
        String server = nullToEmpty(msg.getResponseHeader().getHeader("Server")).toLowerCase(Locale.ROOT);
        if (server.contains("cloudflare")
                || server.contains("akamai")
                || server.contains("incapsula")) {
            String body = msg.getResponseBody() != null
                    ? msg.getResponseBody().toString().toLowerCase(Locale.ROOT)
                    : "";
            if (body.contains("challenge") || body.contains("captcha") || body.contains("access denied")) {
                return true;
            }
        }
        if (msg.getResponseBody() != null) {
            String body = msg.getResponseBody().toString();
            if (body.length() < 20_000) {
                String lower = body.toLowerCase(Locale.ROOT);
                if (lower.contains("cf-chl-")
                        || lower.contains("captcha")
                        || lower.contains("verify you are human")
                        || lower.contains("attention required! | cloudflare")
                        || lower.contains("request unsuccessful. incapsula")) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean isLoginUrl(String url) {
        if (url == null) {
            return false;
        }
        String lower = url.toLowerCase(Locale.ROOT);
        return lower.contains("login")
                || lower.contains("signin")
                || lower.contains("sign-in")
                || lower.contains("auth/")
                || lower.contains("sso");
    }

    private static String nullToEmpty(String value) {
        return value != null ? value : "";
    }
}
