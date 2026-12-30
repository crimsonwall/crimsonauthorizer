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

/** Expected authorization rule: role may or may not access a method/endpoint pattern. */
public class AccessMatrixRule {

    public enum Expectation {
        ALLOW,
        DENY
    }

    private String role;
    private String method;
    private String endpointPattern;
    private Expectation expectation;

    public AccessMatrixRule() {
        this("*", "*", "*", Expectation.DENY);
    }

    public AccessMatrixRule(String role, String method, String endpointPattern, Expectation expectation) {
        this.role = role != null && !role.trim().isEmpty() ? role.trim() : "*";
        this.method = method != null && !method.trim().isEmpty() ? method.trim().toUpperCase() : "*";
        this.endpointPattern = endpointPattern != null && !endpointPattern.trim().isEmpty()
                ? endpointPattern.trim()
                : "*";
        this.expectation = expectation != null ? expectation : Expectation.DENY;
    }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role != null && !role.trim().isEmpty() ? role.trim() : "*"; }
    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method != null && !method.trim().isEmpty() ? method.trim().toUpperCase() : "*"; }
    public String getEndpointPattern() { return endpointPattern; }
    public void setEndpointPattern(String endpointPattern) { this.endpointPattern = endpointPattern != null && !endpointPattern.trim().isEmpty() ? endpointPattern.trim() : "*"; }
    public Expectation getExpectation() { return expectation; }
    public void setExpectation(Expectation expectation) { this.expectation = expectation != null ? expectation : Expectation.DENY; }

    public AccessMatrixRule copy() {
        return new AccessMatrixRule(role, method, endpointPattern, expectation);
    }

    @Override
    public String toString() {
        return role + " " + method + " " + endpointPattern + " -> " + expectation;
    }
}
