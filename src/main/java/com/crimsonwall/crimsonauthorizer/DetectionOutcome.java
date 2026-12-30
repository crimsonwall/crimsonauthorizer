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

/** Rich authorization evaluation result with confidence and explainable reasons. */
public final class DetectionOutcome {

    public enum Confidence {
        HIGH,
        MEDIUM,
        LOW,
        UNKNOWN
    }

    private final EnforcementStatus status;
    private final Confidence confidence;
    private final String reasonCodes;

    public DetectionOutcome(EnforcementStatus status, Confidence confidence, String reasonCodes) {
        this.status = status;
        this.confidence = confidence != null ? confidence : Confidence.UNKNOWN;
        this.reasonCodes = reasonCodes != null ? reasonCodes : "";
    }

    public EnforcementStatus getStatus() {
        return status;
    }

    public Confidence getConfidence() {
        return confidence;
    }

    public String getReasonCodes() {
        return reasonCodes;
    }
}
