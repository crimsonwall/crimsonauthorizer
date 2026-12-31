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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** Checks which headers the "Add user from request" dialog copies. */
class PrefillHeaderTest {

    @Test
    void customKeyAndSecretHeadersAreCopied() {
        assertTrue(UserManagementPanel.isCredentialHeader("X-Access-Key"));
        assertTrue(UserManagementPanel.isCredentialHeader("X-Client-Secret"));
        assertFalse(UserManagementPanel.isCredentialHeader("Sec-WebSocket-Key"));
        assertFalse(UserManagementPanel.isCredentialHeader("Accept"));
    }
}
