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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;
import java.io.File;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Saves the options to a file and reads them again, as a restart of ZAP does. */
class OptionsRoundTripTest {

    @TempDir File folder;

    private CrimsonAutorizeOptions restart(ZapXmlConfiguration config) throws Exception {
        File file = new File(folder, "crimson-config.xml");
        config.save(file);
        CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
        options.load(new ZapXmlConfiguration(file));
        return options;
    }

    private static CrimsonAutorizeOptions empty(ZapXmlConfiguration config) {
        CrimsonAutorizeOptions options = new CrimsonAutorizeOptions();
        options.load(config);
        return options;
    }

    @Test
    void headerRegexWithACommaStaysOnePattern() throws Exception {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        List<String> patterns = List.of("X-CW-.{1,3}", "[a,b]-crimson", "X-CW-Id");
        empty(config).setAuthHeaderRegexToStrip(patterns);
        CrimsonAutorizeOptions loaded = restart(config);
        assertEquals(patterns, loaded.getAuthHeaderRegexToStrip());
        loaded.setAuthHeaderRegexToStrip(List.of());
        assertEquals(List.of(), loaded.getAuthHeaderRegexToStrip());
    }

    @Test
    void savedCommaListIsStillRead() throws Exception {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty(
                "crimsonautorize.authHeaderRegexToStrip", "X-CW-.*,X-CW-.{1,3},X-[a,b],X-\\{,X-Z");
        assertEquals(
                List.of("X-CW-.*", "X-CW-.{1,3}", "X-[a,b]", "X-\\{", "X-Z"),
                restart(config).getAuthHeaderRegexToStrip());
    }

    @Test
    void clearedListDoesNotComeBackFromTheOldKey() throws Exception {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty("crimsonautorize.authHeaderRegexToStrip", "X-CW-.*");
        empty(config).setAuthHeaderRegexToStrip(List.of());
        assertEquals(List.of(), restart(config).getAuthHeaderRegexToStrip());
    }

    @Test
    void otherTextSettingsKeepCommasBracketsAndLines() throws Exception {
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        CrimsonAutorizeOptions options = empty(config);
        options.setBodyStripRegexes("CW-[0-9]{1,3}\ncrimson,[a-z]+");
        options.setAllowedHosts("crimsonwall.com, www.crimsonwall.com");
        String[] patterns = {"[0-9]{1,3}", "[1,2]", "{\"a\":1}", "a,b", "null", " x "};
        options.setUnauthDetectorRules(
                java.util.Arrays.stream(patterns)
                        .map(p -> new EnforcementDetectorRule(
                                EnforcementDetectorRule.RuleType.BODY_REGEX, p, true, false))
                        .collect(java.util.stream.Collectors.toList()));
        options.setInterceptionFilterRules(
                java.util.Arrays.stream(patterns)
                        .map(p -> {
                            InterceptionFilterRule rule = new InterceptionFilterRule();
                            rule.setPattern(p);
                            return rule;
                        })
                        .collect(java.util.stream.Collectors.toList()));
        options.setAccessMatrixRules(List.of(new AccessMatrixRule(
                "[1,2]", "GET", "/x/{1,3}", AccessMatrixRule.Expectation.DENY)));
        CrimsonAutorizeOptions loaded = restart(config);
        assertEquals("CW-[0-9]{1,3}\ncrimson,[a-z]+", loaded.getBodyStripRegexes());
        assertEquals(2, loaded.getAllowedHostsList().size());
        for (int i = 0; i < patterns.length; i++) {
            assertEquals(patterns[i], loaded.getUnauthDetectorRules().get(i).getPattern());
            assertEquals(patterns[i], loaded.getInterceptionFilterRules().get(i).getPattern());
        }
        assertEquals("[1,2]", loaded.getAccessMatrixRules().get(0).getRole());
        assertEquals("/x/{1,3}", loaded.getAccessMatrixRules().get(0).getEndpointPattern());
    }
}
