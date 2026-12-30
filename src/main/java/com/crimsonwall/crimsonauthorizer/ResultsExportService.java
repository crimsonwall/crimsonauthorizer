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
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;

/** Exports authorization test results to CSV, HTML and JSON formats. */
public class ResultsExportService {

    private ResultsExportService() {
        // Utility class
    }

    private static String formatTimestamp(long timestamp) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT);
        return sdf.format(new Date(timestamp));
    }

    private static String formatTimestampUtc(long timestamp) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(new Date(timestamp));
    }

    /** Exports results to a CSV file. */
    public static void exportToCsv(List<AuthorizationResult> results, File outputFile) throws IOException {
        try (BufferedWriter writer =
                new BufferedWriter(
                        new OutputStreamWriter(new FileOutputStream(outputFile), StandardCharsets.UTF_8))) {

            Set<String> allUserNames = new LinkedHashSet<>();
            for (AuthorizationResult result : results) {
                allUserNames.addAll(result.getUserResults().keySet());
            }
            List<String> userList = new ArrayList<>(allUserNames);

            StringBuilder header = new StringBuilder(
                    "ID,Timestamp,Method,URL,Original Status,Original Length,Worst Status,Manual Verdict,Notes,Unauth Status,Unauth Status Code,Unauth Length");
            for (String userName : userList) {
                header.append(",")
                        .append(escapeCsv(userName + " Status"))
                        .append(",")
                        .append(escapeCsv(userName + " Status Code"))
                        .append(",")
                        .append(escapeCsv(userName + " Length"));
            }
            writer.write(header.toString());
            writer.newLine();

            for (AuthorizationResult result : results) {
                writer.write(String.valueOf(result.getId()));
                writer.write(",");
                writer.write(escapeCsv(formatTimestamp(result.getTimestamp())));
                writer.write(",");
                writer.write(escapeCsv(result.getMethod()));
                writer.write(",");
                writer.write(escapeCsv(result.getUrl()));
                writer.write(",");
                writer.write(String.valueOf(result.getOriginalStatusCode()));
                writer.write(",");
                writer.write(String.valueOf(result.getOriginalResponseLength()));
                writer.write(",");
                writer.write(escapeCsv(result.getWorstStatus().getDisplayText()));
                writer.write(",");
                writer.write(escapeCsv(result.getManualVerdict().getDisplayText()));
                writer.write(",");
                writer.write(escapeCsv(result.getNotes()));
                writer.write(",");

                if (result.getUnauthenticatedStatus() != null) {
                    writer.write(escapeCsv(result.getUnauthenticatedStatus().getDisplayText()));
                }
                writer.write(",");
                if (result.getUnauthenticatedMessage() != null
                        && result.getUnauthenticatedMessage().getResponseHeader() != null) {
                    writer.write(String.valueOf(
                            result.getUnauthenticatedMessage()
                                    .getResponseHeader()
                                    .getStatusCode()));
                }
                writer.write(",");
                if (result.getUnauthenticatedMessage() != null
                        && result.getUnauthenticatedMessage().getResponseBody() != null) {
                    writer.write(String.valueOf(
                            result.getUnauthenticatedMessage().getResponseBody().length()));
                }

                for (String userName : userList) {
                    writer.write(",");
                    AuthorizationResult.UserTestResult ur = result.getUserResults().get(userName);
                    if (ur != null) {
                        writer.write(escapeCsv(ur.getStatus().getDisplayText()));
                        writer.write(",");
                        writer.write(String.valueOf(ur.getStatusCode()));
                        writer.write(",");
                        writer.write(String.valueOf(ur.getResponseLength()));
                    } else {
                        writer.write(",,");
                    }
                }
                writer.newLine();
            }
        }
    }

    /** Exports results to an HTML file with color-coded status cells. */
    public static void exportToHtml(List<AuthorizationResult> results, File outputFile) throws IOException {
        try (BufferedWriter writer =
                new BufferedWriter(
                        new OutputStreamWriter(new FileOutputStream(outputFile), StandardCharsets.UTF_8))) {

            Set<String> allUserNames = new LinkedHashSet<>();
            for (AuthorizationResult result : results) {
                allUserNames.addAll(result.getUserResults().keySet());
            }
            List<String> userList = new ArrayList<>(allUserNames);

            writer.write("<!DOCTYPE html>\n<html>\n<head>\n");
            writer.write("<meta charset=\"UTF-8\">\n");
            writer.write("<title>Crimson Authorizer Results</title>\n");
            writer.write("<style>\n");
            writer.write("body { font-family: Arial, sans-serif; margin: 20px; }\n");
            writer.write("table { border-collapse: collapse; width: 100%; }\n");
            writer.write("th, td { border: 1px solid #ddd; padding: 6px; text-align: left; font-size: 13px; }\n");
            writer.write("th { background-color: #333; color: white; }\n");
            writer.write("tr:nth-child(even) { background-color: #f2f2f2; }\n");
            writer.write(".enforced { background-color: #ccff99 !important; }\n");
            writer.write(".bypassed { background-color: #ff9999 !important; }\n");
            writer.write(".undetermined { background-color: #ffcc99 !important; }\n");
            writer.write(".disabled { background-color: #d3d3d3 !important; }\n");
            writer.write(".skipped { background-color: #e8e8e8 !important; }\n");
            writer.write(".invalid_session { background-color: #ff99ff !important; }\n");
            writer.write("</style>\n");
            writer.write("</head>\n<body>\n");

            writer.write("<h1>Crimson Authorizer Results</h1>\n");
            writer.write("<p>Total: " + results.size() + " requests tested</p>\n");

            int enforced = 0, bypassed = 0, undetermined = 0, skipped = 0, disabled = 0, invalidSession = 0;
            for (AuthorizationResult r : results) {
                switch (r.getWorstStatus()) {
                    case ENFORCED: enforced++; break;
                    case BYPASSED: bypassed++; break;
                    case UNDETERMINED: undetermined++; break;
                    case SKIPPED: skipped++; break;
                    case DISABLED: disabled++; break;
                    case INVALID_SESSION: invalidSession++; break;
                    default: break;
                }
            }

            writer.write("<div style=\"margin: 10px 0;\">");
            writer.write("<span class=\"enforced\" style=\"padding: 5px 10px; margin-right: 10px;\">Enforced: " + enforced + "</span>");
            writer.write("<span class=\"bypassed\" style=\"padding: 5px 10px; margin-right: 10px;\">Bypassed: " + bypassed + "</span>");
            writer.write("<span class=\"undetermined\" style=\"padding: 5px 10px; margin-right: 10px;\">Undetermined: " + undetermined + "</span>");
            if (skipped > 0) {
                writer.write("<span class=\"skipped\" style=\"padding: 5px 10px; margin-right: 10px;\">Skipped: " + skipped + "</span>");
            }
            if (disabled > 0) {
                writer.write("<span class=\"disabled\" style=\"padding: 5px 10px; margin-right: 10px;\">Disabled: " + disabled + "</span>");
            }
            if (invalidSession > 0) {
                writer.write("<span class=\"invalid_session\" style=\"padding: 5px 10px; margin-right: 10px;\">Invalid Session: " + invalidSession + "</span>");
            }
            writer.write("</div>\n");

            StringBuilder headerRow = new StringBuilder(
                    "<tr><th>ID</th><th>Timestamp</th><th>Method</th><th>URL</th><th>Orig Status</th><th>Orig Len</th><th>Worst Status</th><th>Verdict</th><th>Notes</th><th>Unauth</th>");
            for (String userName : userList) {
                headerRow.append("<th>").append(escapeHtml(userName)).append("</th>");
            }
            headerRow.append("</tr>\n");
            writer.write("<table>\n");
            writer.write(headerRow.toString());

            for (AuthorizationResult result : results) {
                String cssClass = getCssClass(result.getWorstStatus());
                writer.write("<tr>");
                writer.write("<td>" + result.getId() + "</td>");
                writer.write("<td>" + escapeHtml(formatTimestamp(result.getTimestamp())) + "</td>");
                writer.write("<td>" + escapeHtml(result.getMethod()) + "</td>");
                writer.write("<td>" + escapeHtml(result.getUrl()) + "</td>");
                writer.write("<td>" + result.getOriginalStatusCode() + "</td>");
                writer.write("<td>" + result.getOriginalResponseLength() + "</td>");
                writer.write("<td class=\"" + cssClass + "\">" + escapeHtml(result.getWorstStatus().getDisplayText()) + "</td>");
                writer.write("<td>" + escapeHtml(result.getManualVerdict().getDisplayText()) + "</td>");
                writer.write("<td>" + escapeHtml(result.getNotes()) + "</td>");
                writer.write("<td class=\"" + (result.getUnauthenticatedStatus() != null ? getCssClass(result.getUnauthenticatedStatus()) : "") + "\">"
                        + (result.getUnauthenticatedStatus() != null ? escapeHtml(result.getUnauthenticatedStatus().getDisplayText()) : "") + "</td>");

                for (String userName : userList) {
                    AuthorizationResult.UserTestResult ur = result.getUserResults().get(userName);
                    if (ur != null) {
                        writer.write("<td class=\"" + getCssClass(ur.getStatus()) + "\">"
                                + escapeHtml(ur.getStatus().getDisplayText())
                                + (ur.getStatusCode() > 0 ? " (" + ur.getStatusCode() + ")" : "")
                                + "</td>");
                    } else {
                        writer.write("<td></td>");
                    }
                }

                writer.write("</tr>\n");
            }

            writer.write("</table>\n");
            writer.write("</body>\n</html>\n");
        }
    }

    private static String getCssClass(EnforcementStatus status) {
        if (status == null) {
            return "";
        }
        switch (status) {
            case ENFORCED: return "enforced";
            case BYPASSED: return "bypassed";
            case UNDETERMINED: return "undetermined";
            case DISABLED: return "disabled";
            case SKIPPED: return "skipped";
            case INVALID_SESSION: return "invalid_session";
            default: return "";
        }
    }


    /** Exports redacted findings as SARIF 2.1.0 for CI/code scanning integration. */
    public static void exportToSarif(List<AuthorizationResult> results, File outputFile) throws IOException {
        JSONObject root = new JSONObject();
        root.put("version", "2.1.0");
        root.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        JSONArray runs = new JSONArray();
        JSONObject run = new JSONObject();
        JSONObject tool = new JSONObject();
        JSONObject driver = new JSONObject();
        driver.put("name", "Crimson Authorizer");
        driver.put("informationUri", "https://github.com/crimsonwall/crimsonauthorizer");
        JSONArray rules = new JSONArray();
        JSONObject rule = new JSONObject();
        rule.put("id", "crimson-authorization-bypass");
        rule.put("name", "Authorization Bypass");
        rule.put("shortDescription", JSONObject.fromObject("{\"text\":\"Authorization bypass detected\"}"));
        rule.put("helpUri", "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/");
        rules.add(rule);
        driver.put("rules", rules);
        tool.put("driver", driver);
        run.put("tool", tool);
        JSONArray findings = new JSONArray();
        for (AuthorizationResult r : results) {
            if (r.getWorstStatus() != EnforcementStatus.BYPASSED) continue;
            JSONObject f = new JSONObject();
            f.put("ruleId", "crimson-authorization-bypass");
            f.put("level", "error");
            JSONObject msg = new JSONObject();
            msg.put("text", "Authorization bypass at " + r.getUrl()
                    + " (verdict: " + r.getManualVerdict().getDisplayText() + ")");
            f.put("message", msg);
            JSONArray locations = new JSONArray();
            JSONObject loc = new JSONObject();
            JSONObject physical = new JSONObject();
            JSONObject artifact = new JSONObject();
            artifact.put("uri", r.getUrl());
            physical.put("artifactLocation", artifact);
            loc.put("physicalLocation", physical);
            locations.add(loc);
            f.put("locations", locations);
            JSONObject props = new JSONObject();
            props.put("method", r.getMethod());
            props.put("id", r.getId());
            props.put("notes", r.getNotes());
            f.put("properties", props);
            findings.add(f);
        }
        run.put("results", findings);
        runs.add(run);
        root.put("runs", runs);
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outputFile), StandardCharsets.UTF_8))) {
            writer.write(root.toString(2));
        }
    }

    /** Exports results as a JUnit XML testsuite for CI dashboards. */
    public static void exportToJunit(List<AuthorizationResult> results, File outputFile) throws IOException {
        int failures = 0;
        for (AuthorizationResult r : results) {
            if (r.getWorstStatus() == EnforcementStatus.BYPASSED) failures++;
        }
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outputFile), StandardCharsets.UTF_8))) {
            writer.write("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            writer.write("<testsuite name=\"Crimson Authorizer\" tests=\"" + results.size()
                    + "\" failures=\"" + failures + "\">\n");
            for (AuthorizationResult r : results) {
                String name = escapeXml(r.getMethod() + " " + r.getUrl());
                boolean failed = r.getWorstStatus() == EnforcementStatus.BYPASSED;
                writer.write("  <testcase classname=\"crimson.authorizer\" name=\"" + name + "\">");
                if (failed) {
                    writer.write("<failure message=\"Authorization bypass detected\">Worst status: "
                            + escapeXml(r.getWorstStatus().getDisplayText()) + "\nNotes: "
                            + escapeXml(r.getNotes()) + "</failure>");
                } else if (r.getWorstStatus() != EnforcementStatus.ENFORCED) {
                    // A result without a verdict is not a pass.
                    writer.write("<skipped message=\""
                            + escapeXml(r.getWorstStatus().getDisplayText()) + "\"/>");
                }
                writer.write("</testcase>\n");
            }
            writer.write("</testsuite>\n");
        }
    }

    private static String escapeXml(String value) {
        if (value == null) return "";
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&apos;");
    }

    private static String escapeCsv(String value) {
        if (value == null) {
            return "";
        }
        // Prevent spreadsheet formula injection (leading =, +, -, @, tab or CR)
        if (!value.isEmpty()
                && "+-=@\t\r".indexOf(value.charAt(0)) >= 0) {
            value = "'" + value;
        }
        if (value.contains(",") || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    private static String escapeHtml(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#x27;")
                .replace("/", "&#x2F;");
    }

    /** Exports results to a JSON file with structured data. */
    public static void exportToJson(List<AuthorizationResult> results, File outputFile) throws IOException {
        try (BufferedWriter writer =
                new BufferedWriter(
                        new OutputStreamWriter(new FileOutputStream(outputFile), StandardCharsets.UTF_8))) {

            JSONObject root = new JSONObject();

            JSONObject metadata = new JSONObject();
            metadata.put("timestamp", formatTimestampUtc(System.currentTimeMillis()));
            metadata.put("count", results.size());

            int enforced = 0, bypassed = 0, undetermined = 0, skipped = 0, disabled = 0, invalidSession = 0;
            for (AuthorizationResult r : results) {
                switch (r.getWorstStatus()) {
                    case ENFORCED: enforced++; break;
                    case BYPASSED: bypassed++; break;
                    case UNDETERMINED: undetermined++; break;
                    case SKIPPED: skipped++; break;
                    case DISABLED: disabled++; break;
                    case INVALID_SESSION: invalidSession++; break;
                    default: break;
                }
            }
            JSONObject summary = new JSONObject();
            summary.put("enforced", enforced);
            summary.put("bypassed", bypassed);
            summary.put("undetermined", undetermined);
            summary.put("skipped", skipped);
            summary.put("disabled", disabled);
            summary.put("invalidSession", invalidSession);
            metadata.put("summary", summary);
            root.put("metadata", metadata);

            JSONArray resultsArray = new JSONArray();
            for (AuthorizationResult result : results) {
                JSONObject resultJson = new JSONObject();
                resultJson.put("id", result.getId());
                resultJson.put("timestamp", formatTimestampUtc(result.getTimestamp()));
                resultJson.put("method", result.getMethod());
                resultJson.put("url", result.getUrl());
                resultJson.put("originalStatusCode", result.getOriginalStatusCode());
                resultJson.put("originalLength", result.getOriginalResponseLength());
                resultJson.put("worstStatus", result.getWorstStatus().name());
                resultJson.put("manualVerdict", result.getManualVerdict().name());
                resultJson.put("notes", result.getNotes());

                if (result.getUnauthenticatedStatus() != null) {
                    JSONObject unauthResult = new JSONObject();
                    unauthResult.put("status", result.getUnauthenticatedStatus().name());
                    if (result.getUnauthenticatedMessage() != null
                            && result.getUnauthenticatedMessage().getResponseHeader() != null) {
                        unauthResult.put(
                                "statusCode",
                                result.getUnauthenticatedMessage()
                                        .getResponseHeader()
                                        .getStatusCode());
                    }
                    if (result.getUnauthenticatedMessage() != null
                            && result.getUnauthenticatedMessage().getResponseBody() != null) {
                        unauthResult.put(
                                "responseLength",
                                result.getUnauthenticatedMessage().getResponseBody().length());
                    }
                    resultJson.put("unauthenticated", unauthResult);
                }

                JSONArray userResults = new JSONArray();
                for (Map.Entry<String, AuthorizationResult.UserTestResult> entry :
                        result.getUserResults().entrySet()) {
                    JSONObject userResult = new JSONObject();
                    userResult.put("name", entry.getKey());
                    userResult.put("status", entry.getValue().getStatus().name());
                    userResult.put("statusCode", entry.getValue().getStatusCode());
                    userResult.put("responseLength", entry.getValue().getResponseLength());
                    userResults.add(userResult);
                }
                resultJson.put("userResults", userResults);

                resultsArray.add(resultJson);
            }
            root.put("results", resultsArray);

            writer.write(root.toString(2));
        }
    }
}
