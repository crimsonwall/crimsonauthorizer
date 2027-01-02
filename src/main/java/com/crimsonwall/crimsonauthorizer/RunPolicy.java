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

import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Per-run safety policy: request budget, inter-request delay and adaptive backoff on rate limits.
 */
public class RunPolicy {

    private final int delayMs;
    private final int maxRequests;
    private final AtomicInteger sent = new AtomicInteger(0);
    private long lastRequestAt = 0L;
    private volatile long backoffUntil = 0L;
    private long currentBackoffMs = 2000L;

    /** Says if the tester stopped this run. */
    private volatile BooleanSupplier stopped = () -> false;

    public RunPolicy(int delayMs, int maxRequests) {
        this.delayMs = Math.max(0, Math.min(60000, delayMs));
        this.maxRequests = Math.max(0, maxRequests);
        this.backoffUntil = 0L;
    }

    public static RunPolicy unlimited() {
        return new RunPolicy(0, 0);
    }

    /** Sets the condition that ends this run. */
    RunPolicy stopWhen(BooleanSupplier condition) {
        this.stopped = condition;
        return this;
    }

    /** True when the run must send no more requests. */
    boolean isStopped() {
        return stopped.getAsBoolean();
    }

    public boolean canSend() {
        return maxRequests <= 0 || sent.get() < maxRequests;
    }

    public int getSent() {
        return sent.get();
    }

    public int getMaxRequests() {
        return maxRequests;
    }

    /** Waits for the configured inter-request delay and any adaptive backoff window. */
    public synchronized void waitTurn() {
        long now = System.currentTimeMillis();
        long waitUntil = Math.max(lastRequestAt + delayMs, backoffUntil);
        long sleep = waitUntil - now;
        if (sleep > 0) {
            try {
                Thread.sleep(Math.min(sleep, 30000L));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        lastRequestAt = System.currentTimeMillis();
        sent.incrementAndGet();
    }

    /** Records a response status and schedules backoff for 429/503 responses. */
    public synchronized void recordResponse(HttpMessage msg) {
        if (msg == null || msg.getResponseHeader() == null) {
            return;
        }
        int status = msg.getResponseHeader().getStatusCode();
        if (status == 429 || status == 503) {
            long retryAfterMs = parseRetryAfter(msg.getResponseHeader().getHeader("Retry-After"));
            long wait = retryAfterMs > 0 ? retryAfterMs : currentBackoffMs;
            backoffUntil = System.currentTimeMillis() + Math.min(wait, 30000L);
            currentBackoffMs = Math.min(currentBackoffMs * 2, 30000L);
        }
    }

    private static long parseRetryAfter(String value) {
        if (value == null || value.trim().isEmpty()) {
            return 0L;
        }
        try {
            return Long.parseLong(value.trim()) * 1000L;
        } catch (NumberFormatException e) {
            return 0L;
        }
    }
}
