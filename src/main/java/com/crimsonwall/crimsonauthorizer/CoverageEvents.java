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

import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventPublisher;

/**
 * Tells other add-ons that a test ran, on the ZAP event bus. Nothing needs to listen. Do not put
 * secrets in an event.
 *
 * <p>Do not change this file here. It is a copy of crimsonassist/template/CoverageEvents.java.tmpl.
 */
public final class CoverageEvents {

    private static final String NAME = "crimson.authorizer";
    private static final String COMPLETED = "test.completed";
    private static final String FAILED = "test.failed";

    private static final class Publisher implements EventPublisher {
        @Override
        public String getPublisherName() {
            return NAME;
        }
    }

    private static Publisher publisher;

    private CoverageEvents() {}

    /**
     * Publishes one result.
     *
     * @param testType the test ID, for example WSTG-ATHZ-02
     * @param url the tested URL without a query
     */
    public static synchronized void publish(
            String testType, String method, String url, String identity, boolean completed) {
        try {
            if (publisher == null) {
                Publisher p = new Publisher();
                ZAP.getEventBus().registerPublisher(p, COMPLETED, FAILED);
                publisher = p;
            }
            Map<String, String> params = new LinkedHashMap<>();
            params.put("testType", testType);
            params.put("method", method);
            params.put("url", url == null ? "" : url.split("\\?", 2)[0]);
            params.put("identity", identity == null ? "" : identity);
            ZAP.getEventBus()
                    .publishSyncEvent(
                            publisher,
                            new Event(publisher, completed ? COMPLETED : FAILED, null, params));
        } catch (RuntimeException e) {
            // An event is extra information. It must not break the test itself.
            LogManager.getLogger(CoverageEvents.class).debug("Could not publish an event", e);
        }
    }

    /** Call this when the add-on unloads. Listeners stay registered. */
    public static synchronized void close() {
        if (publisher != null) {
            try {
                ZAP.getEventBus().unregisterPublisher(publisher);
            } catch (RuntimeException e) {
                LogManager.getLogger(CoverageEvents.class).debug("Could not unregister", e);
            }
            publisher = null;
        }
    }
}
