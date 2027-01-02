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
package com.crimsonwall.crimsonauthorizer.mcp;

import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;
import java.util.List;
import java.util.Map;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.addon.mcp.ExtensionMcp;

/** Loads only with the MCP add-on. It registers the tools of this add-on. */
public class ExtensionCrimsonAutorizeMcp extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonAutorizeMcp";

    private McpBridge bridge;

    public ExtensionCrimsonAutorizeMcp() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionCrimsonAutorize.class, ExtensionMcp.class);
    }

    private static <T extends Extension> T extension(Class<T> c) {
        return Control.getSingleton().getExtensionLoader().getExtension(c);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        bridge = new McpBridge(extension(ExtensionMcp.class).getToolRegistry(), "authorizer");
        bridge.add(
                "run_test",
                "Replays the history as each Authorizer test user, for in-scope requests.",
                "auth",
                "changes-state",
                Map.of(),
                List.of(),
                args -> McpBridge.action("crimsonautorize", "runFullTest", Map.of("inScopeOnly", "true")));
        bridge.add(
                "results",
                "Gets the authorization test results.",
                "",
                "read-only",
                Map.of(),
                List.of(),
                args -> McpBridge.view("crimsonautorize", "results", Map.of()));
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        if (bridge != null) {
            bridge.removeAll();
        }
    }

    @Override
    public String getUIName() {
        return "CrimsonAuthorizer MCP support";
    }

    @Override
    public String getDescription() {
        return "Gives AI clients the tools of CrimsonAuthorizer.";
    }
}
