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

import java.net.URI;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import javax.swing.ImageIcon;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import com.crimsonwall.crimsonauthorizer.api.CrimsonAutorizeAPI;
import com.crimsonwall.crimsonauthorizer.config.CrimsonAutorizeOptions;
import com.crimsonwall.crimsonauthorizer.ui.CrimsonAutorizePanel;
import org.zaproxy.zap.network.HttpSenderListener;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * Main extension class for Crimson Authorizer.
 */
public final class ExtensionCrimsonAutorize extends ExtensionAdaptor implements HttpSenderListener {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonAutorize.class);

    public static final String NAME = "ExtensionCrimsonAutorize";
    protected static final String PREFIX = "crimsonautorize";

    private static final int LISTENER_ORDER = 1000;
    private static final int THREAD_POOL_SIZE = 4;

    private static volatile ImageIcon cachedIcon;

    private CrimsonAutorizeOptions options;
    private AuthorizationTester tester;
    private CrimsonAutorizePanel mainPanel;
    private CrimsonAutorizeAPI api;

    private volatile boolean active = false;
    private final List<AuthorizationResult> results = new CopyOnWriteArrayList<>();
    private final Object resultsLock = new Object();
    private final AtomicInteger resultIdCounter = new AtomicInteger(0);
    private final AtomicLong resultsGeneration = new AtomicLong(0);
    private final Map<String, Long> seenSignatures = new ConcurrentHashMap<>();
    private ExecutorService threadPool;

    // Full application test tracking
    private final Object fullTestLock = new Object();
    private volatile boolean fullTestRunning = false;
    private final AtomicInteger fullTestProgress = new AtomicInteger(0);
    private final AtomicInteger fullTestTotal = new AtomicInteger(0);
    private final AtomicInteger fullTestCompleted = new AtomicInteger(0);
    private volatile boolean fullTestCancelled = false;
    private volatile Runnable fullTestCompletionCallback;

    /** Maximum number of pending messages in the queue to prevent overwhelming the system. */
    private static final int MAX_PENDING_MESSAGES = 2000;

    /** Maximum number of stored results to prevent unbounded memory growth. */
    private static final int MAX_RESULTS = 100000;

    /** Maximum number of deduplication signatures before triggering eviction. */
    private static final int MAX_SEEN_SIGNATURES = 10000;

    private final AtomicInteger workerCounter = new AtomicInteger(0);

    /** Changes on Stop, so that waiting replays do not run. */
    private final AtomicLong stopEpoch = new AtomicLong();

    /** Requests that were not tested because the queue was full. */
    private final AtomicInteger droppedRequests = new AtomicInteger();

    /** Maximum size of all messages that wait in the queue. */
    static final long MAX_QUEUED_BYTES = 200L * 1024 * 1024;

    /** Size of the messages that wait in the queue or are in a test now. */
    private final AtomicLong queuedBytes = new AtomicLong();

    /** User tests that did not run because the host was not allowed for the user. */
    private final AtomicInteger hostSkips = new AtomicInteger();

    /** Requests that were not tested because they look destructive. */
    private final AtomicInteger destructiveSkips = new AtomicInteger();

    /** Requests that the ZAP mode did not permit. */
    private final AtomicInteger modeSkips = new AtomicInteger();

    /** Guards the event publisher against a worker that still runs during an unload. */
    private final Object publishLock = new Object();

    /** True after unload. No event goes out then. */
    private boolean publishClosed;

    /** The ZAP session that owns the users and results. */
    private volatile long sessionId = -1;

    /** Shows if a session change was a save or an open. */
    private final SessionData sessionData = new SessionData();

    public ExtensionCrimsonAutorize() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        options = new CrimsonAutorizeOptions();
        tester = new AuthorizationTester(this::isTrustedTarget);
        api = new CrimsonAutorizeAPI(this);

        // Create a bounded thread pool with daemon threads to prevent blocking ZAP shutdown
        BlockingQueue<Runnable> workQueue = new LinkedBlockingQueue<>(MAX_PENDING_MESSAGES);
        threadPool = new ThreadPoolExecutor(
                THREAD_POOL_SIZE,
                THREAD_POOL_SIZE,
                60L, TimeUnit.SECONDS,
                workQueue,
                r -> {
                    Thread t = new Thread(r);
                    t.setDaemon(true);
                    t.setName("CrimsonAutorize-Worker-" + workerCounter.incrementAndGet());
                    return t;
                });
        ((ThreadPoolExecutor) threadPool).allowCoreThreadTimeOut(true);

        extensionHook.addOptionsParamSet(options);
        extensionHook.addSessionListener(
                new SessionChangedListener() {
                    @Override
                    public void sessionChanged(Session session) {
                        // A "Save as" copy keeps the ID. The data shows another session.
                        if (!sessionData.isSame(session)) {
                            sessionId = -1;
                        }
                        onSessionChanged(session == null ? -1 : session.getSessionId());
                    }

                    @Override
                    public void sessionAboutToChange(Session session) {
                        // ZAP can give null here. Read the session that is open now.
                        sessionData.remember(Model.getSingleton().getSession());
                    }

                    @Override
                    public void sessionScopeChanged(Session session) {
                        // The status bar shows a warning when no scope exists.
                        if (hasView() && mainPanel != null) {
                            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.refreshStatus());
                        }
                    }

                    @Override
                    public void sessionModeChanged(Control.Mode mode) {
                        onModeChanged(mode);
                    }
                });
        try {
            Session current = Model.getSingleton().getSession();
            sessionId = current == null ? -1 : current.getSessionId();
            sessionData.remember(current);
        } catch (RuntimeException e) {
            LOGGER.debug("No session at hook time", e);
        }
        extensionHook.addHttpSenderListener(this);
        extensionHook.addApiImplementor(api);

        if (hasView()) {
            // A menu item is a Swing object. With no window it stops the load of the add-on.
            extensionHook.getHookMenu().addPopupMenuItem(
                    new com.crimsonwall.crimsonauthorizer.ui.PopupMenuSendToCrimson(this));
            extensionHook.getHookMenu().addPopupMenuItem(
                    new com.crimsonwall.crimsonauthorizer.ui.PopupMenuAddUserFromRequest(this));
            extensionHook.getHookView().addWorkPanel(getMainPanel());
            extensionHook.getHookView().addOptionPanel(options.getOptionsPanel());
            options.getOptionsPanel().setOnOptionsSaved(this::handleOptionsChanged);
        }

        LOGGER.info("Crimson Authorizer extension hooked successfully");
    }

    /** ZAP calls this after hook(). The panel was built with default values, so load it again. */
    @Override
    public void optionsLoaded() {
        if (mainPanel != null) {
            mainPanel.loadFromOptions();
        }
    }

    /**
     * Credentials and results belong to one engagement. A real session change removes them. A
     * save of the current session keeps the same id and keeps them.
     */
    void onSessionChanged(long newSessionId) {
        if (newSessionId >= 0 && newSessionId == sessionId) {
            return;
        }
        sessionId = newSessionId;
        stopTesting();
        options.clearUsers();
        clearResults();
        droppedRequests.set(0);
        hostSkips.set(0);
        destructiveSkips.set(0);
        modeSkips.set(0);
        refreshUsersTab();
        refreshTableColumns();
    }

    // Safe mode permits no request, so stop all runs. The status bar then shows the reason.
    void onModeChanged(Control.Mode mode) {
        if (mode == Control.Mode.safe) {
            LOGGER.warn("ZAP is in Safe mode. Crimson Authorizer stops and sends no request.");
            stopTesting();
        }
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.refreshStatus());
        }
    }

    /** True when ZAP is in Safe mode. */
    public boolean isSafeModeActive() {
        return ModeGuard.isSafeMode();
    }

    /** Gives the reason code when the ZAP mode does not permit this request, else null. */
    public String getModeRefusal(HttpMessage msg) {
        return ModeGuard.reasonFor(msg);
    }

    // Counts and logs a request that the ZAP mode refuses. Returns true for a refusal.
    private boolean refusedByMode(HttpMessage msg) {
        String reason = ModeGuard.reasonFor(msg);
        if (reason == null) {
            return false;
        }
        modeSkips.incrementAndGet();
        LOGGER.warn("Request not tested, {}: {}", reason, safeUrl(msg));
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.refreshStatus());
        }
        return true;
    }

    public int getModeSkips() {
        return modeSkips.get();
    }

    /** True when an unbound user can bind to the host of this request. */
    private boolean isTrustedTarget(HttpMessage msg) {
        return isAllowListed(msg) || (ScopeUtils.hasScope() && ScopeUtils.isInScope(msg));
    }

    // True when the tester named the host in the allowed hosts option.
    private boolean isAllowListed(HttpMessage msg) {
        return !options.getAllowedHostsList().isEmpty() && allowTestedHost(msg);
    }

    /**
     * Applies the "only in scope" option. The filter stays closed when no scope exists. A host in
     * the allowed hosts option passes then, because the tester named it.
     */
    static boolean passesScope(
            boolean onlyInScope, boolean hasScope, boolean inScope, boolean allowListed) {
        if (!onlyInScope) {
            return true;
        }
        return hasScope ? inScope : allowListed;
    }

    /** True when "only in scope" blocks all requests, because no scope and no host list exist. */
    public boolean isScopeMissing() {
        return options.isOnlyInScope()
                && options.getAllowedHostsList().isEmpty()
                && !ScopeUtils.hasScope();
    }

    /** Names of the enabled users who have no host and cannot get one automatically. */
    public List<String> getUsersWithoutHost() {
        boolean hasTrustSource =
                !options.getAllowedHostsList().isEmpty() || ScopeUtils.hasScope();
        return usersWithoutHost(options.getUsers(), hasTrustSource);
    }

    static List<String> usersWithoutHost(List<AuthCredentials> users, boolean hasTrustSource) {
        List<String> names = new ArrayList<>();
        for (AuthCredentials user : users) {
            if (!hasTrustSource && user.isEnabled() && user.getAllowedHosts().isEmpty()) {
                names.add(user.getUserName());
            }
        }
        return names;
    }

    public int getDroppedRequests() {
        return droppedRequests.get();
    }

    public int getHostSkips() {
        return hostSkips.get();
    }

    public int getDestructiveSkips() {
        return destructiveSkips.get();
    }

    private void countDestructiveSkip() {
        destructiveSkips.incrementAndGet();
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.refreshStatus());
        }
    }

    private void countHostSkips(AuthorizationResult result) {
        for (AuthorizationResult.UserTestResult user : result.getUserResults().values()) {
            if (AuthorizationTester.HOST_NOT_ALLOWED.equals(user.getReasonCodes())) {
                hostSkips.incrementAndGet();
            }
        }
    }

    private void countDropped(String url) {
        LOGGER.warn("Queue full, request not tested ({} dropped): {}",
                droppedRequests.incrementAndGet(), url);
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.refreshStatus());
        }
    }

    private static long sizeOf(HttpMessage msg) {
        return (long) msg.getRequestHeader().toString().length()
                + msg.getRequestBody().length()
                + msg.getResponseHeader().toString().length()
                + msg.getResponseBody().length();
    }

    /** Adds to the queue size. Returns false when the queue would hold too many bytes. */
    static boolean reserveBytes(AtomicLong total, long size, long limit) {
        // Always accept one message, so that a large message can run when the queue is empty.
        long before = total.getAndAdd(size);
        if (before > 0 && before + size > limit) {
            total.addAndGet(-size);
            return false;
        }
        return true;
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    private void handleOptionsChanged() {
        SessionValidator.clearCache();
        refreshTableColumns();
    }

    private boolean isExcludedExtension(HttpMessage msg) {
        try {
            String path = msg.getRequestHeader().getURI().getPath();
            if (path == null || path.isEmpty()) {
                return false;
            }
            path = path.toLowerCase();
            int lastSlash = path.lastIndexOf('/');
            String fileName = lastSlash >= 0 ? path.substring(lastSlash + 1) : path;
            int lastDot = fileName.lastIndexOf('.');
            if (lastDot < 0 || lastDot == fileName.length() - 1) {
                return false;
            }
            String extension = fileName.substring(lastDot + 1);
            return options.getExcludeExtensions().contains(extension);
        } catch (Exception e) {
            LOGGER.debug("Error checking file extension for exclusion", e);
            return false;
        }
    }

    @Override
    public void unload() {
        active = false;
        SessionValidator.clearCache();
        super.unload();

        fullTestCancelled = true;
        // Workers that still run send no more requests.
        stopEpoch.incrementAndGet();
        try {
            if (threadPool != null) {
                // Drop waiting work at once. A long wait here would block the user interface.
                threadPool.shutdownNow();
                try {
                    threadPool.awaitTermination(2, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        } finally {
            // Close the publisher last. A worker must not register it again.
            synchronized (publishLock) {
                publishClosed = true;
                CoverageEvents.close();
            }
        }

        LOGGER.info("Crimson Authorizer extension unloaded");
    }

    // Tells other add-ons that this request was tested.
    private void publishCoverage(AuthorizationResult result) {
        synchronized (publishLock) {
            if (!publishClosed) {
                CoverageEvents.publish(
                        "WSTG-ATHZ-02", result.getMethod(), result.getUrl(), "", true);
            }
        }
    }

    @Override
    public String getAuthor() {
        return "Renico Koen / crimsonwall.com";
    }

    @Override
    public String getDescription() {
        return getMessages().getString(PREFIX + ".desc");
    }

    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsonauthorizer").toURL();
        } catch (Exception e) {
            return null;
        }
    }

    /** Returns the add-on's icon, cached for reuse. */
    public static ImageIcon getIcon() {
        if (cachedIcon == null) {
            java.net.URL resource =
                    ExtensionCrimsonAutorize.class.getResource("resources/crimsonauthorizer-icon.png");
            if (resource == null) {
                cachedIcon = new ImageIcon();
            } else {
                cachedIcon = new ImageIcon(DisplayUtils.getScaledIcon(resource).getImage());
            }
        }
        return cachedIcon;
    }

    // --- HttpSenderListener ---

    @Override
    public int getListenerOrder() {
        return LISTENER_ORDER;
    }

    @Override
    public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
        // Not needed - we work with responses
    }

    @Override
    public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {
        if (!active || msg == null) {
            return;
        }

        // Only process proxy traffic, unless testRequester is enabled
        if (initiator == HttpSender.PROXY_INITIATOR) {
            // Always process proxied requests
        } else if (initiator == HttpSender.MANUAL_REQUEST_INITIATOR && options.isTestRequester()) {
            // Process Requester requests only if enabled
        } else {
            return;
        }

        // Skip our own replayed requests. ZAP can replace the user object, so check both.
        if (AuthorizationTester.isOwnSend()) {
            return;
        }
        if (msg.getUserObject() instanceof String
                && AuthorizationTester.REPLAY_MARKER.equals(msg.getUserObject())) {
            return;
        }

        if (!passesFilters(msg)) {
            return;
        }

        // This check is before deduplication. A refused request is not "seen".
        if (refusedByMode(msg)) {
            return;
        }

        // Check if thread pool queue is full to prevent overwhelming the system
        if (isQueueFull()) {
            countDropped(safeUrl(msg));
            return;
        }

        if (options.isDeduplicateRequests() && isDuplicate(msg)) {
            return;
        }

        try {
            if (!submitReplay(msg)) {
                forgetSignature(msg);
                countDropped(safeUrl(msg));
            }
        } catch (RejectedExecutionException e) {
            forgetSignature(msg);
            countDropped(safeUrl(msg));
        }
    }

    // Returns false when the waiting messages use too much memory.
    private boolean submitReplay(HttpMessage msg) {
        long generation = resultsGeneration.get();
        long epoch = stopEpoch.get();
        long size = sizeOf(msg);
        if (!reserveBytes(queuedBytes, size, MAX_QUEUED_BYTES)) {
            return false;
        }
        try {
            // Copy now. A later listener can change the response of the live message.
            HttpMessage copy = msg.cloneAll();
            // The copy has no history reference. Alerts can need it.
            copy.setHistoryRef(msg.getHistoryRef());
            threadPool.submit(
                    () -> {
                        try {
                            if (epoch == stopEpoch.get()) {
                                processMessage(copy, generation, epoch);
                            }
                        } finally {
                            queuedBytes.addAndGet(-size);
                        }
                    });
        } catch (RuntimeException e) {
            queuedBytes.addAndGet(-size);
            throw e;
        }
        return true;
    }

    /** Applies response, method, extension, scope and interception filter checks. */
    private boolean passesFilters(HttpMessage msg) {
        return passesFilters(
                msg, options.isSafeMethodsOnly(), options.isExcludeLogoutPaths());
    }

    private boolean passesFilters(
            HttpMessage msg, boolean safeMethodsOnlyOverride, boolean excludeLogoutPathsOverride) {
        if (msg.getResponseHeader() == null || msg.getResponseHeader().isEmpty()) {
            return false;
        }
        int code = msg.getResponseHeader().getStatusCode();
        if (code <= 0) {
            return false;
        }

        if (options.isSkipNoContent() && code == 204) {
            LOGGER.debug("Skipping 204 No Content response - no body to compare");
            return false;
        }

        if (isExcludedExtension(msg)) {
            return false;
        }

        if (!allowTestedHost(msg)) {
            LOGGER.debug("Skipping host not in allowed hosts list: {}", safeUrl(msg));
            return false;
        }

        if (safeMethodsOnlyOverride && !isSafeMethod(msg)) {
            LOGGER.debug("Skipping non-safe method {} (safe methods only mode)",
                    msg.getRequestHeader().getMethod());
            return false;
        }

        if (excludeLogoutPathsOverride && isLogoutLike(msg)) {
            LOGGER.debug("Skipping logout/session-destroying endpoint: {}", safeUrl(msg));
            return false;
        }

        // Enforce ZAP scope when scope is defined and the option is enabled.
        boolean hasScope = ScopeUtils.hasScope();
        if (!passesScope(
                options.isOnlyInScope(),
                hasScope,
                hasScope && ScopeUtils.isInScope(msg),
                isAllowListed(msg))) {
            LOGGER.debug("Skipping out-of-scope request: {}", safeUrl(msg));
            return false;
        }

        List<InterceptionFilterRule> filterRules = new ArrayList<>(options.getInterceptionFilterRules());
        if (!filterRules.isEmpty()) {
            InterceptionFilter filter = new InterceptionFilter(filterRules);
            if (!filter.shouldTest(msg)) {
                return false;
            }
        }

        // This check is last, so the count holds only requests that pass all other filters.
        if (!options.isAllowDestructiveOperations() && isDestructive(msg)) {
            LOGGER.debug("Skipping destructive-risk endpoint (allowDestructiveOperations=false): {}",
                    safeUrl(msg));
            countDestructiveSkip();
            return false;
        }
        return true;
    }

    private static boolean isDestructive(HttpMessage msg) {
        String method = msg.getRequestHeader().getMethod();
        String url = msg.getRequestHeader().getURI().toString();
        return EndpointRisk.classify(method, url) == EndpointRisk.Risk.DESTRUCTIVE;
    }

    private boolean allowTestedHost(HttpMessage msg) {
        List<String> allowed = options.getAllowedHostsList();
        if (allowed.isEmpty()) {
            return true;
        }
        try {
            String host = msg.getRequestHeader().getURI().getHost();
            if (host == null) {
                return false;
            }
            String lower = host.toLowerCase();
            for (String allowedHost : allowed) {
                if (lower.equals(allowedHost) || lower.endsWith("." + allowedHost)) {
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static boolean isLogoutLike(HttpMessage msg) {
        try {
            String path = msg.getRequestHeader().getURI().getPath();
            if (path == null) {
                return false;
            }
            String lower = path.toLowerCase();
            return lower.contains("/logout")
                    || lower.contains("/log-out")
                    || lower.contains("/signout")
                    || lower.contains("/sign-out")
                    || lower.contains("/logoff")
                    || lower.contains("/log-off")
                    || lower.contains("/endsession")
                    || lower.contains("/end-session")
                    || lower.contains("destroy-session")
                    || lower.contains("kill-session");
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isSafeMethod(HttpMessage msg) {
        String method = msg.getRequestHeader().getMethod();
        return method == null
                || "GET".equalsIgnoreCase(method)
                || "HEAD".equalsIgnoreCase(method)
                || "OPTIONS".equalsIgnoreCase(method);
    }

    private String signatureOf(HttpMessage msg) {
        return RequestSignature.generateSignature(
                msg, options.isDeduplicationIncludeBody() || !isSafeMethod(msg), null);
    }

    // A dropped request was not tested. Remove its signature, so the next one is tested.
    private void forgetSignature(HttpMessage msg) {
        if (options.isDeduplicateRequests()) {
            seenSignatures.remove(signatureOf(msg));
        }
    }

    private boolean isDuplicate(HttpMessage msg) {
        String signature = signatureOf(msg);
        long now = System.currentTimeMillis();
        long window = options.getDeduplicationWindowMs();
        final boolean[] duplicate = {false};
        seenSignatures.compute(signature, (key, lastSeen) -> {
            if (lastSeen != null && (now - lastSeen) < window) {
                duplicate[0] = true;
                return lastSeen;
            }
            return now;
        });

        if (seenSignatures.size() > MAX_SEEN_SIGNATURES) {
            seenSignatures.entrySet().removeIf(e -> (now - e.getValue()) > window);
            while (seenSignatures.size() > MAX_SEEN_SIGNATURES) {
                Map.Entry<String, Long> oldest = null;
                for (Map.Entry<String, Long> entry : seenSignatures.entrySet()) {
                    if (oldest == null || entry.getValue() < oldest.getValue()) {
                        oldest = entry;
                    }
                }
                if (oldest == null) {
                    break;
                }
                seenSignatures.remove(oldest.getKey());
            }
        }
        return duplicate[0];
    }

    private boolean isQueueFull() {
        if (threadPool instanceof ThreadPoolExecutor) {
            ThreadPoolExecutor tpe = (ThreadPoolExecutor) threadPool;
            return tpe.getQueue().size() >= MAX_PENDING_MESSAGES;
        }
        return false;
    }

    private static String safeUrl(HttpMessage msg) {
        try {
            return msg.getRequestHeader().getURI().toString();
        } catch (Exception e) {
            return "unknown";
        }
    }

    /** Process an intercepted message: snapshot config, replay with modified creds, store result. */
    private void processMessage(HttpMessage msg, long generation, long epoch) {
        processMessage(
                msg, generation, RunPolicy.unlimited().stopWhen(() -> epoch != stopEpoch.get()));
    }

    private void processMessage(HttpMessage msg, long generation, RunPolicy policy) {
        // The mode can change while a request waits in the queue.
        if (refusedByMode(msg)) {
            return;
        }
        try {
            // Snapshot current configuration for consistency
            List<AuthCredentials> userSnapshot = new ArrayList<>(options.getUsers());
            boolean testUnauth = options.isTestUnauthenticated();
            List<EnforcementDetectorRule> unauthRules = new ArrayList<>(options.getUnauthDetectorRules());
            boolean andLogic = options.isUseAndLogic();
            List<String> authHeadersToStrip = new ArrayList<>(options.getAuthHeadersToStrip());
            List<String> authHeaderRegexToStrip = new ArrayList<>(options.getAuthHeaderRegexToStrip());
            int maxMessageSize = options.getMaxMessageSize();
            int bodySimilarityThreshold = options.getBodySimilarityThreshold();
            List<Pattern> bodyStripRegexes = parseStripRegexes(options.getBodyStripRegexes());
            boolean replaceDynamicTokens = options.isReplaceDynamicTokens();
            boolean useZapUsers = options.isUseZapUsers();
            List<AccessMatrixRule> matrixRules = new ArrayList<>(options.getAccessMatrixRules());

            AuthorizationResult result =
                    tester.testRequest(
                            msg,
                            userSnapshot,
                            testUnauth,
                            unauthRules,
                            andLogic,
                            authHeadersToStrip,
                            authHeaderRegexToStrip,
                            maxMessageSize,
                            bodySimilarityThreshold,
                            bodyStripRegexes,
                            replaceDynamicTokens,
                            useZapUsers,
                            policy);

            if (result != null) {
                AccessMatrixEvaluator.apply(result, matrixRules);
                boolean added = false;
                synchronized (resultsLock) {
                    if (generation != resultsGeneration.get()) {
                        return;
                    }
                    result.setId(resultIdCounter.incrementAndGet());
                    results.add(result);
                    trimResults();
                    added = true;
                }
                if (added) {
                    // A run that ended early did not complete the test.
                    if (!result.isIncomplete()) {
                        publishCoverage(result);
                    }
                    countHostSkips(result);
                    notifyResultAdded(result);
                    if (result.getWorstStatus() == EnforcementStatus.BYPASSED && options.isEnableAlerts()) {
                        AlertRaiser.raiseAuthorizationBypass(msg, result, "Replay");
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.error("Error processing message for authorization testing", e);
        }
    }

    /**
     * Parses strip regexes string into a list of Pattern objects. Default dynamic-token patterns
     * from {@link TokenStripper} are always included first.
     */
    private List<Pattern> parseStripRegexes(String regexesStr) {
        List<Pattern> patterns = new ArrayList<>(TokenStripper.getComparisonPatterns());
        if (regexesStr == null || regexesStr.trim().isEmpty()) {
            return patterns;
        }

        String[] lines = regexesStr.split("\\r?\\n");
        for (String line : lines) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty()) {
                try {
                    patterns.add(Pattern.compile(trimmed));
                } catch (Exception e) {
                    LOGGER.warn("Invalid strip regex pattern: {}", trimmed, e);
                }
            }
        }
        return patterns;
    }

    /** Trims the results list to prevent unbounded memory growth. Caller holds resultsLock. */
    private void trimResults() {
        int max = Math.max(1, Math.min(MAX_RESULTS, options.getMaxResults()));
        int excess = results.size() - max;
        if (excess > 0) {
            results.subList(0, excess).clear();
        }
    }

    private void notifyResultAdded(AuthorizationResult result) {
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.addResult(result));
        }
    }

    private void notifyTestingStateChanged() {
        if (hasView() && mainPanel != null) {
            boolean state = active;
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.setTestingActive(state));
        }
    }

    // --- Public API ---

    public void startTesting() {
        active = true;
        seenSignatures.clear();
        notifyTestingStateChanged();
        LOGGER.info("Crimson Authorizer testing started");
        List<String> unbound = getUsersWithoutHost();
        if (!unbound.isEmpty()) {
            LOGGER.warn("These users have no host and will not be tested: {}", unbound);
        }
    }

    public void stopTesting() {
        active = false;
        stopEpoch.incrementAndGet();
        cancelFullTest();
        SessionValidator.clearCache();
        notifyTestingStateChanged();
        LOGGER.info("Crimson Authorizer testing stopped");
    }

    public boolean isActive() {
        return active;
    }

    public void clearResults() {
        synchronized (resultsLock) {
            resultsGeneration.incrementAndGet();
            results.clear();
            resultIdCounter.set(0);
        }
        droppedRequests.set(0);
        hostSkips.set(0);
        destructiveSkips.set(0);
        modeSkips.set(0);
        seenSignatures.clear();
        SessionValidator.clearCache();
        AlertRaiser.clearRaisedAlerts();
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.clearTable());
        }
    }

    /**
     * Submits an HTTP message for authorization testing via the thread pool.
     *
     * @return true if the message was submitted for testing, false if rejected.
     */
    public boolean submitForTesting(HttpMessage msg) {
        if (msg == null || threadPool == null || refusedByMode(msg)) {
            return false;
        }
        if (isQueueFull()) {
            countDropped(safeUrl(msg));
            return false;
        }
        try {
            boolean accepted = submitReplay(msg);
            if (!accepted) {
                countDropped(safeUrl(msg));
            }
            return accepted;
        } catch (RejectedExecutionException e) {
            LOGGER.warn("Testing queue full, cannot submit manual test");
            return false;
        }
    }

    public List<AuthorizationResult> getResults() {
        return Collections.unmodifiableList(new ArrayList<>(results));
    }

    /** Replaces all stored results (used when loading a saved session). */
    public void replaceResults(List<AuthorizationResult> newResults) {
        synchronized (resultsLock) {
            resultsGeneration.incrementAndGet();
            results.clear();
            int maxId = 0;
            if (newResults != null) {
                for (AuthorizationResult result : newResults) {
                    if (result != null) {
                        results.add(result);
                        maxId = Math.max(maxId, result.getId());
                    }
                }
            }
            resultIdCounter.set(maxId);
            trimResults();
        }
        SessionValidator.clearCache();
        AlertRaiser.clearRaisedAlerts();
        if (hasView() && mainPanel != null) {
            List<AuthorizationResult> loaded = getResults();
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.setResults(loaded));
        }
    }

    public CrimsonAutorizeOptions getOptions() {
        return options;
    }

    public List<AuthCredentials> getUsers() {
        return options.getUsers();
    }

    public void addUser(AuthCredentials user) {
        options.addUser(user);
        SessionValidator.clearCache();
        refreshUsersTab();
        refreshTableColumns();
    }

    public void removeUser(String userName) {
        options.removeUser(userName);
        SessionValidator.clearCache();
        refreshUsersTab();
        refreshTableColumns();
    }

    /**
     * Re-tests a single result by re-running the authorization test on its original message.
     * The result is updated in place with new test data.
     */
    public void retest(AuthorizationResult oldResult) {
        if (oldResult == null || oldResult.getOriginalMessage() == null) {
            LOGGER.warn("Cannot re-test null result or result with no original message");
            return;
        }
        if (refusedByMode(oldResult.getOriginalMessage())) {
            return;
        }
        if (isQueueFull()) {
            LOGGER.warn("Testing queue full, cannot re-test {}", oldResult.getUrl());
            return;
        }

        long generation = resultsGeneration.get();
        long epoch = stopEpoch.get();
        try {
            threadPool.submit(() -> {
                if (epoch != stopEpoch.get()) {
                    return;
                }
                try {
                    List<AuthCredentials> userSnapshot = new ArrayList<>(options.getUsers());
                    boolean testUnauth = options.isTestUnauthenticated();
                    List<EnforcementDetectorRule> unauthRules = new ArrayList<>(options.getUnauthDetectorRules());
                    boolean andLogic = options.isUseAndLogic();
                    List<String> authHeadersToStrip = new ArrayList<>(options.getAuthHeadersToStrip());
                    List<String> authHeaderRegexToStrip = new ArrayList<>(options.getAuthHeaderRegexToStrip());
                    int maxMessageSize = options.getMaxMessageSize();
                    int bodySimilarityThreshold = options.getBodySimilarityThreshold();
                    List<Pattern> bodyStripRegexes = parseStripRegexes(options.getBodyStripRegexes());
                    boolean replaceDynamicTokens = options.isReplaceDynamicTokens();
                    boolean useZapUsers = options.isUseZapUsers();
                    List<AccessMatrixRule> matrixRules = new ArrayList<>(options.getAccessMatrixRules());

                    AuthorizationResult newResult = tester.testRequest(
                            oldResult.getOriginalMessage(),
                            userSnapshot,
                            testUnauth,
                            unauthRules,
                            andLogic,
                            authHeadersToStrip,
                            authHeaderRegexToStrip,
                            maxMessageSize,
                            bodySimilarityThreshold,
                            bodyStripRegexes,
                            replaceDynamicTokens,
                            useZapUsers,
                            RunPolicy.unlimited().stopWhen(() -> epoch != stopEpoch.get()));

                    if (newResult != null) {
                        AccessMatrixEvaluator.apply(newResult, matrixRules);
                        newResult.setId(oldResult.getId());
                        // Keep the review work of the tester.
                        newResult.setManualVerdict(oldResult.getManualVerdict());
                        newResult.setNotes(oldResult.getNotes());
                        boolean replaced = false;
                        // An incomplete run must not replace a stored result.
                        if (newResult.isIncomplete()) {
                            LOGGER.warn("Re-test did not complete, old result kept: {}",
                                    newResult.getUrl());
                        }
                        synchronized (resultsLock) {
                            if (generation != resultsGeneration.get()) {
                                return;
                            }
                            for (int i = 0; !newResult.isIncomplete() && i < results.size(); i++) {
                                if (results.get(i).getId() == oldResult.getId()) {
                                    results.set(i, newResult);
                                    replaced = true;
                                    break;
                                }
                            }
                        }

                        if (replaced) {
                            countHostSkips(newResult);
                        }
                        if (replaced && hasView() && mainPanel != null) {
                            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.updateResult(newResult));
                        }
                        if (newResult.getWorstStatus() == EnforcementStatus.BYPASSED
                                && options.isEnableAlerts()) {
                            AlertRaiser.raiseAuthorizationBypass(
                                    newResult.getOriginalMessage(), newResult, "Retest");
                        }

                        LOGGER.info("Re-test ended for URL: {}", newResult.getUrl());
                    }
                } catch (Exception e) {
                    LOGGER.error("Error re-testing result for URL: {}", oldResult.getUrl(), e);
                }
            });
        } catch (RejectedExecutionException e) {
            LOGGER.warn("Testing queue full, cannot re-test {}", oldResult.getUrl());
        }
    }

    /** Renames a user across all stored results. */
    public void renameUser(String oldName, String newName) {
        if (oldName == null || newName == null) {
            return;
        }
        for (AuthorizationResult result : results) {
            result.renameUser(oldName, newName);
        }
    }

    public void refreshTableColumns() {
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.refreshTableColumns());
        }
    }

    public void refreshUsersTab() {
        if (hasView() && mainPanel != null) {
            javax.swing.SwingUtilities.invokeLater(() -> mainPanel.refreshUsersTab());
        }
    }

    public CrimsonAutorizePanel getMainPanel() {
        if (mainPanel == null) {
            mainPanel = new CrimsonAutorizePanel(this);
        }
        return mainPanel;
    }

    /**
     * Tests all unique HTTP messages currently in the Site Tree that are within scope.
     * Preserves method, headers, and request body of each captured request.
     */
    public int testAllInScopeUrls(boolean inScopeOnly) {
        return testAllInScopeUrls(inScopeOnly, null);
    }

    public int testAllInScopeUrls(boolean inScopeOnly, Runnable completionCallback) {
        List<HttpMessage> messages = inScopeOnly
                ? SiteTreeUtils.getAllMessages(true)
                : SiteTreeUtils.getAllMessages(false);
        return testMessages(
                messages,
                options.getFullTestDelayMs(),
                options.isSafeMethodsOnly(),
                options.isExcludeLogoutPaths(),
                completionCallback);
    }

    /**
     * Runs a full test over an explicit, selected list of Site Tree requests.
     */
    public int testMessages(
            List<HttpMessage> messages,
            int delayMs,
            boolean safeMethodsOnlyOverride,
            boolean excludeLogoutPathsOverride,
            Runnable completionCallback) {
        if (messages == null || messages.isEmpty()) {
            return 0;
        }
        if (ModeGuard.isSafeMode()) {
            LOGGER.warn("ZAP is in Safe mode, full test not started");
            return 0;
        }
        // The filters reject every request then. A run would show progress and no results.
        if (isScopeMissing()) {
            LOGGER.warn("No scope and no allowed host, full test not started");
            return 0;
        }
        synchronized (fullTestLock) {
            if (fullTestRunning) {
                LOGGER.warn("Full application test already running");
                return 0;
            }
            fullTestRunning = true;
            fullTestCancelled = false;
            fullTestTotal.set(messages.size());
            fullTestCompleted.set(0);
            fullTestProgress.set(0);
            fullTestCompletionCallback = completionCallback;
        }

        LOGGER.info("Starting full application test for {} selected requests", messages.size());

        final long generation = resultsGeneration.get();
        final long epoch = stopEpoch.get();
        final int delay = Math.max(0, Math.min(5000, delayMs));
        try {
            threadPool.submit(() -> runFullTest(
                    messages,
                    generation,
                    epoch,
                    delay,
                    safeMethodsOnlyOverride,
                    excludeLogoutPathsOverride));
        } catch (RejectedExecutionException e) {
            LOGGER.warn("Testing queue full, cannot start full application test");
            synchronized (fullTestLock) {
                fullTestRunning = false;
                fullTestTotal.set(0);
            }
            return 0;
        }
        return messages.size();
    }

    private void runFullTest(
            List<HttpMessage> messages,
            long generation,
            long epoch,
            int delayMs,
            boolean safeMethodsOnlyOverride,
            boolean excludeLogoutPathsOverride) {
        HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
        RunPolicy policy =
                new RunPolicy(delayMs, options.getMaxRequestsPerRun())
                        .stopWhen(() -> fullTestCancelled || epoch != stopEpoch.get());
        int index = 0;
        try {
            for (HttpMessage original : messages) {
                if (policy.isStopped()
                        || ModeGuard.isSafeMode()
                        || Thread.currentThread().isInterrupted()
                        || !policy.canSend()) {
                    if (!policy.canSend()) {
                        LOGGER.warn("Request budget reached ({}), stopping full test",
                                policy.getMaxRequests());
                    }
                    break;
                }
                index++;
                try {
                    if (original == null || original.getRequestHeader() == null) {
                        continue;
                    }
                    if (!passesFilters(
                            original, safeMethodsOnlyOverride, excludeLogoutPathsOverride)) {
                        continue;
                    }
                    HttpMessage baseline = original.cloneAll();
                    baseline.setUserObject(AuthorizationTester.REPLAY_MARKER);
                    if (!policy.canSend()) {
                        break;
                    }
                    // Protected mode skips an out of scope request and continues.
                    if (refusedByMode(baseline)) {
                        continue;
                    }
                    policy.waitTurn();
                    // The tester can stop the run during the delay.
                    if (policy.isStopped()) {
                        break;
                    }
                    AuthorizationTester.send(sender, baseline);
                    policy.recordResponse(baseline);
                    processMessage(baseline, generation, policy);
                } catch (Exception e) {
                    LOGGER.error("Error testing site tree request: {}",
                            original != null ? safeUrl(original) : "null", e);
                } finally {
                    int completed = fullTestCompleted.incrementAndGet();
                    int total = fullTestTotal.get();
                    if (total > 0) {
                        fullTestProgress.set((int) ((completed * 100.0) / total));
                    }
                }
            }
        } finally {
            synchronized (fullTestLock) {
                fullTestRunning = false;
            }
            Runnable callback = fullTestCompletionCallback;
            fullTestCompletionCallback = null;
            if (callback != null) {
                try {
                    callback.run();
                } catch (Exception e) {
                    LOGGER.error("Error in full test completion callback", e);
                }
            }
            LOGGER.info("Full application test completed ({}/{} requests, cancelled={})",
                    fullTestCompleted.get(), fullTestTotal.get(), fullTestCancelled);
        }
    }

    /** Tests all URLs in the Site Tree (scope-aware). */
    public int testAllInScopeUrls() {
        return testAllInScopeUrls(true);
    }

    /** Cancels the running full application test. */
    public void cancelFullTest() {
        fullTestCancelled = true;
        LOGGER.info("Full application test cancellation requested");
    }

    public boolean isFullTestRunning() {
        return fullTestRunning;
    }

    public int getFullTestProgress() {
        return fullTestProgress.get();
    }

    public int getFullTestTotal() {
        return fullTestTotal.get();
    }

    public int getFullTestCompleted() {
        return fullTestCompleted.get();
    }

    public boolean isFullTestCancelled() {
        return fullTestCancelled;
    }

    /** Resets full test tracking after completion. */
    public void resetFullTestTracking() {
        synchronized (fullTestLock) {
            fullTestRunning = false;
            fullTestCancelled = false;
            fullTestProgress.set(0);
            fullTestTotal.set(0);
            fullTestCompleted.set(0);
            fullTestCompletionCallback = null;
        }
    }

    public boolean hasContexts() {
        return ScopeUtils.hasContexts();
    }

    public String getScopeDescription() {
        return ScopeUtils.getScopeDescription();
    }

    public String getSiteTreeSummary() {
        return SiteTreeUtils.getSiteTreeSummary();
    }
}
