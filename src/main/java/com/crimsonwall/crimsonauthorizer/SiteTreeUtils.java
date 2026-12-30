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
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.tree.DefaultMutableTreeNode;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.model.SiteNode;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Utility class for extracting HTTP messages and URLs from ZAP's Site Tree at runtime.
 */
public class SiteTreeUtils {

    private static final Logger LOGGER = LogManager.getLogger(SiteTreeUtils.class);

    private SiteTreeUtils() {
        // Utility class
    }

    /**
     * Gets all unique URLs from the Site Tree.
     *
     * @return List of unique URLs, or empty list if Site Tree not accessible.
     */
    public static List<String> getAllUrls() {
        List<HttpMessage> messages = getAllMessages(false);
        List<String> urls = new ArrayList<>();
        for (HttpMessage msg : messages) {
            try {
                String url = msg.getRequestHeader().getURI().toString();
                if (!urls.contains(url)) {
                    urls.add(url);
                }
            } catch (Exception ignored) {
            }
        }
        Collections.sort(urls);
        return urls;
    }

    /**
     * Gets URLs within scope.
     *
     * @return List of in-scope URLs.
     */
    public static List<String> getInScopeUrls() {
        List<HttpMessage> messages = getAllMessages(true);
        List<String> inScope = new ArrayList<>();
        for (HttpMessage msg : messages) {
            try {
                String url = msg.getRequestHeader().getURI().toString();
                if (!inScope.contains(url) && ScopeUtils.isInScope(url)) {
                    inScope.add(url);
                }
            } catch (Exception ignored) {
            }
        }
        Collections.sort(inScope);
        return inScope;
    }

    /**
     * Gets unique HTTP messages from the Site Tree, preserving method, headers and body. Messages
     * are cloned so callers cannot mutate ZAP's session.
     *
     * @param inScopeOnly If true, only messages whose URL is in scope are returned.
     */
    public static List<HttpMessage> getAllMessages(boolean inScopeOnly) {
        try {
            Model model = Model.getSingleton();
            if (model == null) {
                return Collections.emptyList();
            }
            Session session = model.getSession();
            if (session == null) {
                return Collections.emptyList();
            }

            Object siteMap = ReflectionUtils.invokeMethod(session, "getSiteTree");
            if (siteMap == null) {
                return Collections.emptyList();
            }

            Object rootNode = ReflectionUtils.invokeMethod(siteMap, "getRoot");
            if (rootNode == null) {
                return Collections.emptyList();
            }

            Map<String, HttpMessage> messagesBySignature = new LinkedHashMap<>();
            traverseNode(rootNode, messagesBySignature, inScopeOnly);

            List<HttpMessage> messages = new ArrayList<>(messagesBySignature.values());
            LOGGER.info("Extracted {} unique HTTP messages from Site Tree{}",
                    messages.size(), inScopeOnly ? " (in scope)" : "");
            return messages;

        } catch (Exception e) {
            LOGGER.warn("Failed to access Site Tree: {}", e.getMessage());
            LOGGER.debug("Full error:", e);
            return Collections.emptyList();
        }
    }

    /** Gets URL count. */
    public static int getUrlCount() {
        return getAllMessages(false).size();
    }

    /** Checks if Site Tree has URLs. */
    public static boolean hasUrls() {
        return getUrlCount() > 0;
    }

    /** Gets summary of Site Tree. */
    public static String getSiteTreeSummary() {
        List<HttpMessage> all = getAllMessages(false);
        int total = all.size();
        if (total == 0) {
            return "No URLs in Site Tree (browse your application first)";
        }

        int inScope = 0;
        for (HttpMessage msg : all) {
            if (ScopeUtils.isInScope(msg)) {
                inScope++;
            }
        }

        if (inScope == total) {
            return total + " requests (all in scope)";
        }

        return total + " requests (" + inScope + " in scope)";
    }

    private static void traverseNode(
            Object nodeObj, Map<String, HttpMessage> messages, boolean inScopeOnly) {
        if (!(nodeObj instanceof DefaultMutableTreeNode)) {
            return;
        }
        DefaultMutableTreeNode node = (DefaultMutableTreeNode) nodeObj;
        try {
            HttpMessage msg = null;
            Object userObject = node.getUserObject();
            if (userObject instanceof HttpMessage) {
                msg = (HttpMessage) userObject;
            }
            if (msg == null && node instanceof SiteNode) {
                SiteNode siteNode = (SiteNode) node;
                HistoryReference ref = siteNode.getHistoryReference();
                if (ref != null) {
                    try {
                        msg = ref.getHttpMessage();
                    } catch (Exception e) {
                        LOGGER.debug("Unable to load history message for site node", e);
                    }
                }
            }

            if (msg != null && msg.getRequestHeader() != null) {
                String url = msg.getRequestHeader().getURI().toString();
                if (!inScopeOnly || ScopeUtils.isInScope(url)) {
                    String signature = RequestSignature.generateSignature(msg, true, null);
                    if (!signature.isEmpty() && !messages.containsKey(signature)) {
                        HttpMessage clone = msg.cloneAll();
                        clone.setUserObject(null);
                        messages.put(signature, clone);
                    }
                }
            }

            Enumeration<?> children = node.children();
            while (children.hasMoreElements()) {
                traverseNode(children.nextElement(), messages, inScopeOnly);
            }
        } catch (Exception e) {
            LOGGER.debug("Error traversing node", e);
        }
    }
}
