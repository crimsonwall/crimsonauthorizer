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

import java.util.List;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.zaproxy.zap.extension.users.ExtensionUserManagement;
import org.zaproxy.zap.model.Context;
import org.zaproxy.zap.users.User;

/** Resolves an existing ZAP Context User by name so ZAP auth/session state can be reused. */
public final class ZapUserResolver {

    private ZapUserResolver() {}

    public static User findUser(String name) {
        if (name == null || name.trim().isEmpty()) {
            return null;
        }
        try {
            Model model = Model.getSingleton();
            if (model == null || model.getSession() == null) {
                return null;
            }
            Session session = model.getSession();
            ExtensionUserManagement ext = Control.getSingleton()
                    .getExtensionLoader()
                    .getExtension(ExtensionUserManagement.class);
            if (ext == null) {
                return null;
            }
            List<Context> contexts = session.getContexts();
            for (Context context : contexts) {
                List<User> users = ext.getUIConfiguredUsers(context.getId());
                if (users == null) {
                    continue;
                }
                for (User user : users) {
                    if (name.equalsIgnoreCase(user.getName())) {
                        return user;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }
}
