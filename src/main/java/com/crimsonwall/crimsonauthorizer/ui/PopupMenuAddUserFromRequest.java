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
package com.crimsonwall.crimsonauthorizer.ui;

import org.parosproxy.paros.Constant;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.view.popup.PopupMenuItemHttpMessageContainer;
import com.crimsonwall.crimsonauthorizer.ExtensionCrimsonAutorize;

/**
 * Popup menu item that creates a test user prefilled with headers from the selected HTTP request.
 */
public class PopupMenuAddUserFromRequest extends PopupMenuItemHttpMessageContainer {

    private static final long serialVersionUID = 1L;

    private final transient ExtensionCrimsonAutorize extension;

    public PopupMenuAddUserFromRequest(ExtensionCrimsonAutorize extension) {
        super(Constant.messages.getString("crimsonautorize.popup.addUser"), false);
        this.extension = extension;
        setIcon(ExtensionCrimsonAutorize.getIcon());
        setToolTipText(Constant.messages.getString("crimsonautorize.popup.addUser.tooltip"));
    }

    @Override
    protected void performAction(HttpMessage msg) {
        if (extension == null || msg == null) {
            return;
        }
        CrimsonAutorizePanel panel = extension.getMainPanel();
        panel.setTabFocus();
        panel.selectUsersTab();
        panel.getConfigurationPanel().getUserPanel().addUserFromRequest(msg);
    }

    @Override
    public boolean isSafe() {
        return true;
    }
}
