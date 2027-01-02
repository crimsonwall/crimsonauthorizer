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

import java.util.function.Predicate;
import java.util.function.Supplier;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The ZAP mode rule for every request that this add-on sends. Safe mode permits no request.
 * Protected mode permits only a URL in scope. The allowed hosts option does not change this.
 */
final class ModeGuard {

    /** Reason code: ZAP is in Safe mode. */
    static final String SAFE_MODE = "ZAP_SAFE_MODE";

    /** Reason code: ZAP is in Protected mode and the URL is out of scope. */
    static final String PROTECTED_MODE = "ZAP_PROTECTED_MODE";

    /** Gives the present ZAP mode. Tests replace it. */
    static volatile Supplier<Control.Mode> modeSource = ModeGuard::currentMode;

    /** Says if a URL is in scope. Tests replace it. */
    static volatile Predicate<String> scopeSource = ScopeUtils::isInScope;

    private ModeGuard() {}

    // There is no controller in a unit test. Then no mode applies.
    private static Control.Mode currentMode() {
        Control control = Control.getSingleton();
        return control == null ? null : control.getMode();
    }

    /**
     * The mode rule.
     *
     * @return the reason code for a refusal, or null when the request can go
     */
    static String reason(Control.Mode mode, boolean inScope) {
        if (mode == Control.Mode.safe) {
            return SAFE_MODE;
        }
        if (mode == Control.Mode.protect && !inScope) {
            return PROTECTED_MODE;
        }
        return null;
    }

    /** Applies the rule to one request. Call this immediately before each send. */
    static String reasonFor(HttpMessage msg) {
        Control.Mode mode = modeSource.get();
        // Only Protected mode needs the scope.
        boolean inScope =
                mode != Control.Mode.protect
                        || scopeSource.test(msg.getRequestHeader().getURI().toString());
        return reason(mode, inScope);
    }

    /** True when ZAP is in Safe mode. */
    static boolean isSafeMode() {
        return modeSource.get() == Control.Mode.safe;
    }
}
