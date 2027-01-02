# Changelog

All notable changes to this add-on will be documented in this file.

## [Unreleased]

### Fixed

- The add-on loads in ZAP with no window when a display is set but not available.
- Users and results of a "Save as" copy do not stay when you open the original again.

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.
- Test results are published on the ZAP event bus, for example for Crimson Assist.

### Fixed
- The add-on follows the ZAP mode. Safe mode sends no request and stops the tests.
- Protected mode sends only URLs in scope. This includes the session validation URL.
- A user who was not verified because of the ZAP mode is not shown as enforced.
- The test uses a copy of the request. Other add-ons cannot change the baseline.
- Stop and a session change end a running test before the next request.
- A test that ended early is not shown as enforced. A re-test that ended early keeps the old result.
- An unload leaves no event publisher behind.

## [1.1.2] - 2026-12-31

### Fixed
- The options page fits the options window. Long text wraps.
- The empty results text shows as formatted text, not as HTML source.
- A test user is bound to a host only when the request carries one of the user's headers.
- You can see and edit the host list of each user. The API `addUser` accepts `hosts`.
- A header edit keeps the host list.
- A row where every test user was skipped is not shown as enforced.
- The status bar shows users without a host, host skips, dropped requests and a missing scope.
- "Only test URLs in ZAP scope" tests nothing when no scope exists. Allowed hosts still pass.
- GET requests such as `/api/deleteUser/5` or `?action=deleteUser` are destructive again.
- Generated values do not hide a bypass. These are times, one-time values and trace identifiers.
  A GET or HEAD baseline is sent one more time when bodies differ. Live data, such as totals, is
  compared. A request identifier is removed only when it is a UUID or a long random value.
- A CSRF token that was not replaced gives no enforced verdict, also when other tokens were replaced.
- Equal login or challenge pages are undetermined, unless the unauthenticated replay gets a
  different kind of response. A page with a sign-out link is normal content.
- "Add user from request" also copies headers with "key" or "secret" in the name.
- The test queue has a size limit in bytes.
- The add-on loads in the ZAP desktop app. It failed at start with a `StackOverflowError`.
- The Settings tab and the result columns show the stored options after start. They showed
  default values, and "Save" could replace your settings.
- A full test does not start when no scope and no allowed host exist. The API returns an error.
- The status bar counts requests that were not tested because they look destructive.
- A request that was dropped for queue size is tested when you send it again.
- A host edit and a running test cannot add a second host to a user.
- A header-strip pattern with a comma, such as `{1,3}`, is not split after a restart. Saved
  settings of the old form are still read.

## [1.1.1] - 2026-12-30

### Fixed
- A new ZAP session stops testing and removes test users, results, the queue and caches.
- Each test user is bound to a host. Credentials are not sent to other hosts. A user that you type
  by hand binds to its first target, only when that target is in scope or in the allowed hosts.
- A context without an include rule is no longer treated as a scope.
- A 304 baseline gets a new unconditional request. It never reads as enforced.
- Response comparison keeps UUIDs and times, so different records are not a bypass.
- The full test dialog no longer changes the global "safe methods only" and logout options.
- Stop and unload cancel queued replays and the full test. Own requests are not tested again.
- Replays do not use the ZAP global cookie store.
- User prefill keeps only credential headers. Missing non-credential headers no longer skip a user.
- A large queue counts dropped requests in the log. Deduplication includes the body of unsafe methods.
- Destructive endpoint words apply to unsafe methods and whole action names only.
- Login and challenge text does not reject equal protected content.
- A failed CSRF replay is undetermined. Allow rules in the access matrix stop alerts.
- Alerts show the request that proves the bypass. Header regex rules stay on one line.
- Body changes keep the body charset. Re-test keeps verdicts and notes. New results keep the selection.
- The full test sends only visible rows. A 403 or 404 baseline is undetermined.
- JUnit export marks results without a verdict as skipped. Save shows a warning about secrets.
- Saved results keep confidence and reason codes. CSV headers are quoted correctly.

## 1.1.0 beta

### Fixed
- User editing crash caused by clearing an unmodifiable header list; duplicate/rename/edit now preserve all user settings and keep result keys in sync
- Full application test now preserves original HTTP method/headers/body, uses captured authenticated requests, handles cancellation/queue rejection and resets state reliably
- 204 handling and option naming corrected (`skip204`, default enabled); 5xx responses, network failures, 204 and ambiguous redirects are no longer misclassified
- Credential replay safety: scope enforcement when scope is defined, optional safe-methods-only mode, configurable header stripping without forced defaults, URI path-based extension exclusion
- Detection rule status-code equality, worst-status precedence for invalid sessions, session validation cache key and transient-error handling
- Concurrency/lifecycle races: options copy-on-write lists, synchronised result updates/generation invalidation on clear, configurable result limits, bounded dedup map
- Message viewer layout persistence, light/dark theme adaptation, removed-header/status/body diff highlighting, large-response null handling
- API/UI synchronisation, expanded API option/rule actions, collision-free result keys, consistent result limits
- Build portability: removed absolute resource symlink and stale duplicate Gradle file; version aligned to 1.1.0
- Ease-of-use pass: always-visible main toolbar, onboarding empty state with direct actions, popup "Add Test User from request", popup start-and-test confirmation, auto-switch to Results on start, filter summary/empty states, follow-results checkbox, keyboard shortcuts, localized rule labels/dialog text, settings/options guidance notes

### Added
- Semantic response classifier, JSON structural comparison, confidence/reason codes and baseline validity checks
- Safe-by-default policy controls: read-only default, destructive endpoint filtering, allowed-host allowlist, request budget, adaptive 429/503 backoff, consent confirmation
- Coverage dashboard, expected-access matrix editor/evaluator, safe sibling-method and bounded numeric ID variant generation
- Run comparison on Load Results, SARIF 2.1.0 and JUnit XML export, AES-256-GCM encrypted user-profile export/import
- Optional binding to ZAP Context Users by name
- Fixed ZAP alert contract: unique plugin ID, real evidence substring, history reference, otherInfo/tags, dedup
- Selectable Full Application Test dialog with search, in-scope filtering, safe-method and logout-path exclusions, configurable delay between requests
- Result persistence: Save Results / Load Results (including messages, manual verdicts and notes)
- Manual review verdict/notes per result with table columns and export support
- Optional endpoint grouping with normalised path templates and Hits count
- Automatic CSRF/nonce token capture from user token headers/cookies or validation response and replacement in replayed requests
- Request deduplication to prevent re-testing identical requests from SPA polling
- Fuzzy body comparison with configurable similarity threshold and body strip regexes
- Per-user session validity check with configurable validation URL and regex (detects expired tokens)
- Re-test individual results from the context menu
- Results table filter bar with status combo and URL substring search
- "Send to Crimson Authorizer" popup menu from History/Sites tree
- JSON export format for downstream tooling
- Expanded ZAP API: runFullTest, cancelFullTest, setTestUnauthenticated, setEnableAlerts, setDeduplicateRequests actions; fullTestStatus, resultsJson, options views
- User profile import/export to JSON file (with security warning about plaintext credentials)
- INVALID_SESSION enforcement status with purple color coding
- Invalid session status included in HTML/CSV/JSON exports

## 1.0.0 beta

### Added
- Initial release of Crimson Autorize add-on
- Automated authorization enforcement detection
- HTTP traffic interception and replay with substituted credentials
- Multi-user support with per-user enforcement detectors
- Interception filters for request filtering
- Match/replace rules for request modification
- Color-coded results table with dynamic columns
- CSV and HTML export
- ZAP REST API for automation
- Enable/disable alerts option to control whether authorization bypasses are registered as ZAP alerts (enabled by default)
