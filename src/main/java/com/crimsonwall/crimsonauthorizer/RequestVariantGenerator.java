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

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Generates opt-in read-only request variants: safe sibling HTTP methods and bounded numeric
 * path/query ID neighbours. Never generates write methods.
 */
public final class RequestVariantGenerator {

    private static final Pattern NUMERIC_SEGMENT = Pattern.compile("(/)(\\d+)(?=/|\\?|$)");

    private RequestVariantGenerator() {
        // Utility class
    }

    public static List<HttpMessage> generate(
            List<HttpMessage> messages, boolean probeSafeMethods, int idRadius) {
        Map<String, HttpMessage> variants = new LinkedHashMap<>();
        for (HttpMessage msg : messages) {
            if (msg == null || msg.getRequestHeader() == null) {
                continue;
            }
            addVariant(variants, msg.cloneAll());
            if (probeSafeMethods) {
                String originalMethod = msg.getRequestHeader().getMethod();
                for (String method : new String[] {"GET", "HEAD", "OPTIONS"}) {
                    if (!method.equalsIgnoreCase(originalMethod)
                            && EndpointRisk.isReadOnly(method, safeUrl(msg))) {
                        HttpMessage clone = msg.cloneAll();
                        clone.getRequestHeader().setMethod(method);
                        clone.setRequestBody(new byte[0]);
                        clone.getRequestHeader().setContentLength(0);
                        addVariant(variants, clone);
                    }
                }
            }
            int radius = Math.max(0, Math.min(5, idRadius));
            if (radius > 0) {
                for (HttpMessage variant : mutateNumericIds(msg, radius)) {
                    addVariant(variants, variant);
                }
            }
        }
        return new ArrayList<>(variants.values());
    }

    private static void addVariant(Map<String, HttpMessage> variants, HttpMessage msg) {
        try {
            msg.setUserObject(null);
            String signature = RequestSignature.generateSignature(msg, true, null);
            if (!signature.isEmpty() && !variants.containsKey(signature)) {
                variants.put(signature, msg);
            }
        } catch (Exception ignored) {
        }
    }

    private static List<HttpMessage> mutateNumericIds(HttpMessage original, int radius) {
        List<HttpMessage> result = new ArrayList<>();
        try {
            String url = original.getRequestHeader().getURI().toString();
            Matcher matcher = NUMERIC_SEGMENT.matcher(url);
            List<int[]> ranges = new ArrayList<>();
            List<Long> values = new ArrayList<>();
            while (matcher.find()) {
                ranges.add(new int[] {matcher.start(2), matcher.end(2)});
                try {
                    values.add(Long.parseLong(matcher.group(2)));
                } catch (NumberFormatException e) {
                    values.add(null);
                }
            }
            for (int r = 0; r < ranges.size(); r++) {
                Long value = values.get(r);
                if (value == null) {
                    continue;
                }
                for (int delta = -radius; delta <= radius; delta++) {
                    if (delta == 0) {
                        continue;
                    }
                    long candidate = value + delta;
                    if (candidate < 0) {
                        continue;
                    }
                    int[] range = ranges.get(r);
                    String newUrl = url.substring(0, range[0])
                            + candidate
                            + url.substring(range[1]);
                    HttpMessage clone = original.cloneAll();
                    clone.getRequestHeader().setURI(
                            new org.apache.commons.httpclient.URI(newUrl, true));
                    clone.setUserObject(null);
                    result.add(clone);
                }
            }
        } catch (Exception ignored) {
        }
        return result;
    }

    private static String safeUrl(HttpMessage msg) {
        try {
            return msg.getRequestHeader().getURI().toString();
        } catch (Exception e) {
            return "";
        }
    }
}
