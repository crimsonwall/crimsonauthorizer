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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Stores authentication headers for a single test user/role. */
public class AuthCredentials {

    private String userName;
    private final List<HeaderEntry> headers;
    private final List<EnforcementDetectorRule> detectorRules;
    private final List<MatchReplaceRule> matchReplaceRules;
    private boolean enabled;
    private String validationUrl;
    private String validationMatchRegex;
    private boolean validationEnabled;

    /** Hosts that can receive these credentials. An empty set means "not bound yet". */
    private final Set<String> allowedHosts = ConcurrentHashMap.newKeySet();

    /** A single header name/value pair. */
    public static class HeaderEntry {
        private String name;
        private String value;

        public HeaderEntry() {
            this("", "");
        }

        public HeaderEntry(String name, String value) {
            this.name = name != null ? name : "";
            this.value = value != null ? value : "";
        }

        public HeaderEntry(HeaderEntry other) {
            this(other != null ? other.name : "", other != null ? other.value : "");
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name != null ? name : "";
        }

        public String getValue() {
            return value;
        }

        public void setValue(String value) {
            this.value = value != null ? value : "";
        }

        @Override
        public String toString() {
            return name + ": " + value;
        }
    }

    public AuthCredentials() {
        this("User");
    }

    public AuthCredentials(String userName) {
        this.userName = userName != null ? userName : "";
        this.headers = new ArrayList<>();
        this.detectorRules = new ArrayList<>();
        this.matchReplaceRules = new ArrayList<>();
        this.enabled = true;
        this.validationUrl = "";
        this.validationMatchRegex = "";
        this.validationEnabled = false;
    }

    public AuthCredentials(AuthCredentials other) {
        this(other != null ? other.userName : "");
        if (other == null) {
            return;
        }
        this.enabled = other.enabled;
        this.validationUrl = other.validationUrl;
        this.validationMatchRegex = other.validationMatchRegex;
        this.validationEnabled = other.validationEnabled;
        this.allowedHosts.addAll(other.allowedHosts);
        for (HeaderEntry h : other.headers) {
            this.headers.add(new HeaderEntry(h));
        }
        for (EnforcementDetectorRule r : other.detectorRules) {
            this.detectorRules.add(r.copy());
        }
        for (MatchReplaceRule r : other.matchReplaceRules) {
            this.matchReplaceRules.add(r.copy());
        }
    }

    public String getUserName() {
        return userName;
    }

    public void setUserName(String userName) {
        this.userName = userName != null ? userName : "";
    }

    public Set<String> getAllowedHosts() {
        return Collections.unmodifiableSet(allowedHosts);
    }

    public void addAllowedHost(String host) {
        if (host != null && !host.trim().isEmpty()) {
            allowedHosts.add(host.trim().toLowerCase(Locale.ROOT));
        }
    }

    /** Replaces the host list with the hosts in a text. Commas or spaces separate the hosts. */
    public synchronized void setAllowedHosts(String text) {
        allowedHosts.clear();
        if (text != null) {
            for (String part : text.split("[,\\s]+")) {
                addAllowedHost(hostOf(part));
            }
        }
    }

    // Accepts a host name or a URL. Removes the scheme, the path and the port.
    private static String hostOf(String entry) {
        String host = entry.trim();
        int scheme = host.indexOf("://");
        if (scheme >= 0) {
            host = host.substring(scheme + 3);
        }
        int slash = host.indexOf('/');
        if (slash >= 0) {
            host = host.substring(0, slash);
        }
        return host.replaceFirst(":\\d+$", "");
    }

    /** True when a request to this host can get these credentials now or bind this user. */
    public synchronized boolean canUseHost(String host, boolean trusted) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        return allowedHosts.isEmpty()
                ? trusted
                : allowedHosts.contains(host.toLowerCase(Locale.ROOT));
    }

    /**
     * Says if these credentials can go to a host. An unbound user binds to the first host, but
     * only when the caller trusts the target.
     *
     * @param host host of the target request
     * @param trusted true when the host is in scope or in the allowed hosts option
     */
    public synchronized boolean bindToHost(String host, boolean trusted) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        if (allowedHosts.isEmpty()) {
            if (!trusted) {
                return false;
            }
            addAllowedHost(host);
        }
        return allowedHosts.contains(host.toLowerCase(Locale.ROOT));
    }

    public List<HeaderEntry> getHeaders() {
        return Collections.unmodifiableList(headers);
    }

    public void addHeader(String name, String value) {
        headers.add(new HeaderEntry(name, value));
    }

    public void clearHeaders() {
        headers.clear();
    }

    public void setHeaders(List<HeaderEntry> newHeaders) {
        headers.clear();
        if (newHeaders != null) {
            for (HeaderEntry h : newHeaders) {
                if (h != null) {
                    headers.add(new HeaderEntry(h));
                }
            }
        }
    }

    public void removeHeader(String name) {
        headers.removeIf(h -> h.getName().equalsIgnoreCase(name));
    }

    public List<EnforcementDetectorRule> getDetectorRules() {
        return Collections.unmodifiableList(detectorRules);
    }

    public void addDetectorRule(EnforcementDetectorRule rule) {
        if (rule != null) {
            detectorRules.add(rule);
        }
    }

    public void clearDetectorRules() {
        detectorRules.clear();
    }

    public void setDetectorRules(List<EnforcementDetectorRule> rules) {
        detectorRules.clear();
        if (rules != null) {
            for (EnforcementDetectorRule rule : rules) {
                if (rule != null) {
                    detectorRules.add(rule.copy());
                }
            }
        }
    }

    public List<MatchReplaceRule> getMatchReplaceRules() {
        return Collections.unmodifiableList(matchReplaceRules);
    }

    public void addMatchReplaceRule(MatchReplaceRule rule) {
        if (rule != null) {
            matchReplaceRules.add(rule);
        }
    }

    public void clearMatchReplaceRules() {
        matchReplaceRules.clear();
    }

    public void setMatchReplaceRules(List<MatchReplaceRule> rules) {
        matchReplaceRules.clear();
        if (rules != null) {
            for (MatchReplaceRule rule : rules) {
                if (rule != null) {
                    matchReplaceRules.add(rule.copy());
                }
            }
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getValidationUrl() {
        return validationUrl;
    }

    public void setValidationUrl(String validationUrl) {
        this.validationUrl = validationUrl != null ? validationUrl : "";
    }

    public String getValidationMatchRegex() {
        return validationMatchRegex;
    }

    public void setValidationMatchRegex(String validationMatchRegex) {
        this.validationMatchRegex = validationMatchRegex != null ? validationMatchRegex : "";
    }

    public boolean isValidationEnabled() {
        return validationEnabled;
    }

    public void setValidationEnabled(boolean validationEnabled) {
        this.validationEnabled = validationEnabled;
    }

    /**
     * Copies all mutable fields from another credentials object. It is synchronized, so a test
     * worker cannot bind a host while the host list is empty for a moment.
     */
    public synchronized void copyFrom(AuthCredentials other) {
        if (other == null || other == this) {
            return;
        }
        this.userName = other.userName;
        this.enabled = other.enabled;
        this.validationUrl = other.validationUrl;
        this.validationMatchRegex = other.validationMatchRegex;
        this.validationEnabled = other.validationEnabled;
        // The tester owns the host list. A header edit does not remove a binding.
        allowedHosts.clear();
        allowedHosts.addAll(other.allowedHosts);
        setHeaders(other.headers);
        setDetectorRules(other.detectorRules);
        setMatchReplaceRules(other.matchReplaceRules);
    }

    /** Validates a header name according to RFC 7230. */
    public static boolean isValidHeaderName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                return false;
            }
            if ("()<>@,;:\\\"/[]?{}".indexOf(c) >= 0) {
                return false;
            }
        }
        return true;
    }

    @Override
    public String toString() {
        return userName + " (" + headers.size() + " headers)";
    }
}
