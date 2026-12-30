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

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Saves and loads complete test results (including messages, verdicts and notes) as a JSON file
 * so a testing session can be resumed later.
 */
public final class ResultsPersistenceService {

    private static final int FORMAT_VERSION = 1;

    private ResultsPersistenceService() {
        // Utility class
    }

    public static void save(List<AuthorizationResult> results, File file) throws IOException {
        JSONObject root = new JSONObject();
        root.put("format", "crimsonauthorizer-results");
        root.put("version", FORMAT_VERSION);
        root.put("savedAt", System.currentTimeMillis());

        JSONArray arr = new JSONArray();
        for (AuthorizationResult result : results) {
            JSONObject obj = new JSONObject();
            obj.put("id", result.getId());
            obj.put("timestamp", result.getTimestamp());
            obj.put("method", result.getMethod());
            obj.put("url", result.getUrl());
            obj.put("originalStatusCode", result.getOriginalStatusCode());
            obj.put("originalResponseLength", result.getOriginalResponseLength());
            obj.put("manualVerdict", result.getManualVerdict().name());
            obj.put("notes", result.getNotes());
            JSONObject original = messageToJson(result.getOriginalMessage());
            if (original != null) {
                obj.put("originalMessage", original);
            }
            if (result.getUnauthenticatedStatus() != null) {
                JSONObject unauth = new JSONObject();
                unauth.put("status", result.getUnauthenticatedStatus().name());
                if (result.getUnauthenticatedConfidence() != null) {
                    unauth.put("confidence", result.getUnauthenticatedConfidence().name());
                }
                unauth.put("reasons", result.getUnauthenticatedReasons() == null ? "" : result.getUnauthenticatedReasons());
                JSONObject unauthMsg = messageToJson(result.getUnauthenticatedMessage());
                if (unauthMsg != null) {
                    unauth.put("message", unauthMsg);
                }
                obj.put("unauthenticated", unauth);
            }
            JSONArray userResults = new JSONArray();
            for (AuthorizationResult.UserTestResult ur : result.getUserResults().values()) {
                JSONObject user = new JSONObject();
                user.put("userName", ur.getUserName());
                user.put("status", ur.getStatus().name());
                if (ur.getConfidence() != null) {
                    user.put("confidence", ur.getConfidence().name());
                }
                user.put("reasons", ur.getReasonCodes() == null ? "" : ur.getReasonCodes());
                user.put("statusCode", ur.getStatusCode());
                user.put("responseLength", ur.getResponseLength());
                JSONObject msg = messageToJson(ur.getModifiedMessage());
                if (msg != null) {
                    user.put("message", msg);
                }
                userResults.add(user);
            }
            obj.put("userResults", userResults);
            arr.add(obj);
        }
        root.put("results", arr);

        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(file), StandardCharsets.UTF_8))) {
            writer.write(root.toString(2));
        }
    }

    public static List<AuthorizationResult> load(File file) throws IOException {
        String content = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
        JSONObject root = JSONObject.fromObject(content);
        if (!"crimsonauthorizer-results".equals(root.optString("format", ""))) {
            throw new IOException("Not a Crimson Authorizer results file");
        }
        List<AuthorizationResult> results = new ArrayList<>();
        JSONArray arr = root.optJSONArray("results");
        if (arr == null) {
            return results;
        }
        for (Object item : arr) {
            if (!(item instanceof JSONObject)) {
                continue;
            }
            JSONObject obj = (JSONObject) item;
            HttpMessage original = obj.has("originalMessage")
                    ? messageFromJson(obj.optJSONObject("originalMessage"))
                    : null;
            AuthorizationResult result = new AuthorizationResult(
                    obj.optInt("id", results.size() + 1),
                    obj.optString("method", ""),
                    obj.optString("url", ""),
                    original,
                    obj.optInt("originalResponseLength", 0));
            result.setTimestamp(obj.optLong("timestamp", System.currentTimeMillis()));
            try {
                result.setManualVerdict(AuthorizationResult.ReviewVerdict.valueOf(
                        obj.optString("manualVerdict", "NONE")));
            } catch (IllegalArgumentException e) {
                result.setManualVerdict(AuthorizationResult.ReviewVerdict.NONE);
            }
            result.setNotes(obj.optString("notes", ""));

            JSONObject unauth = obj.optJSONObject("unauthenticated");
            if (unauth != null) {
                try {
                    result.setUnauthenticatedStatus(
                            EnforcementStatus.valueOf(unauth.optString("status", "UNDETERMINED")));
                } catch (IllegalArgumentException e) {
                    result.setUnauthenticatedStatus(EnforcementStatus.UNDETERMINED);
                }
                result.setUnauthenticatedConfidence(confidenceOf(unauth));
                result.setUnauthenticatedReasons(unauth.optString("reasons", ""));
                JSONObject unauthMsg = unauth.optJSONObject("message");
                if (unauthMsg != null) {
                    result.setUnauthenticatedMessage(messageFromJson(unauthMsg));
                }
            }

            JSONArray userResults = obj.optJSONArray("userResults");
            if (userResults != null) {
                for (Object uObj : userResults) {
                    if (!(uObj instanceof JSONObject)) {
                        continue;
                    }
                    JSONObject u = (JSONObject) uObj;
                    String userName = u.optString("userName", "User");
                    EnforcementStatus status;
                    try {
                        status = EnforcementStatus.valueOf(u.optString("status", "UNDETERMINED"));
                    } catch (IllegalArgumentException e) {
                        status = EnforcementStatus.UNDETERMINED;
                    }
                    HttpMessage msg = u.has("message")
                            ? messageFromJson(u.optJSONObject("message"))
                            : null;
                    int responseLength = u.optInt(
                            "responseLength",
                            msg != null && msg.getResponseBody() != null
                                    ? msg.getResponseBody().length()
                                    : 0);
                    int statusCode = u.optInt(
                            "statusCode",
                            msg != null && msg.getResponseHeader() != null
                                    ? msg.getResponseHeader().getStatusCode()
                                    : 0);
                    AuthorizationResult.UserTestResult restored =
                            new AuthorizationResult.UserTestResult(
                                    userName, msg, status, responseLength, statusCode);
                    restored.setConfidence(confidenceOf(u));
                    restored.setReasonCodes(u.optString("reasons", ""));
                    result.addUserResult(restored);
                }
            }
            results.add(result);
        }
        return results;
    }

    private static DetectionOutcome.Confidence confidenceOf(JSONObject obj) {
        try {
            return DetectionOutcome.Confidence.valueOf(obj.optString("confidence", "UNKNOWN"));
        } catch (IllegalArgumentException e) {
            return DetectionOutcome.Confidence.UNKNOWN;
        }
    }

    private static JSONObject messageToJson(HttpMessage msg) {
        if (msg == null) {
            return null;
        }
        JSONObject obj = new JSONObject();
        if (msg.getRequestHeader() != null) {
            obj.put("requestHeader", msg.getRequestHeader().toString());
        }
        if (msg.getRequestBody() != null) {
            obj.put("requestBody", Base64.getEncoder().encodeToString(msg.getRequestBody().getBytes()));
        }
        if (msg.getResponseHeader() != null && !msg.getResponseHeader().isEmpty()) {
            obj.put("responseHeader", msg.getResponseHeader().toString());
        }
        if (msg.getResponseBody() != null) {
            obj.put("responseBody", Base64.getEncoder().encodeToString(msg.getResponseBody().getBytes()));
        }
        return obj;
    }

    private static HttpMessage messageFromJson(JSONObject obj) {
        if (obj == null) {
            return null;
        }
        String requestHeader = obj.optString("requestHeader", "");
        if (requestHeader.isEmpty()) {
            return null;
        }
        try {
            HttpMessage msg = new HttpMessage();
            msg.setRequestHeader(requestHeader);
            if (obj.has("requestBody")) {
                msg.setRequestBody(Base64.getDecoder().decode(obj.optString("requestBody", "")));
            }
            String responseHeader = obj.optString("responseHeader", "");
            if (!responseHeader.isEmpty()) {
                msg.setResponseHeader(responseHeader);
                if (obj.has("responseBody")) {
                    msg.setResponseBody(Base64.getDecoder().decode(obj.optString("responseBody", "")));
                }
            }
            return msg;
        } catch (Exception e) {
            return null;
        }
    }
}
