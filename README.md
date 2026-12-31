# Crimson Authorizer

ZAP add-on that automatically detects authorization bypasses by replaying HTTP requests with substituted credentials.

## Why


Crimson Authorizer is a plugin for ZAP that continuously tests authorization as you browse. Inspired by the Autorize extension for Burp Suite (https://github.com/portswigger/autorize) which is using a very elegant approach to automated authorization testing. Crimson Authorizer intercepts your authenticated requests, replays them with different user credentials (or unauthenticated), and compares the responses to detect authorization bypasses. This makes it easier to find access control vulnerabilities during testing.

## Typical Usage

Crimson Authorizer is designed to fit naturally into your penetration testing workflow. Here's how to use it:

### Step 1: Capture Unprivileged User Credentials

1. **Configure ZAP to proxy your browser** (if not already set up)
2. **Log in as an unprivileged user** (e.g., a regular user, low-privilege account, or another user role you want to test)
3. **Capture the authentication headers** from a login request or any authenticated request:
   - In ZAP, go to the **Request** tab
   - Find the authentication headers (typically `Cookie`, `Authorization`, or custom headers)
   - Copy the header names and values (in other words, the entire header line)

### Step 2: Configure Test Users

Tip: you can also right-click a captured authenticated request in History or Sites and choose
**Add Crimson Authorizer Test User** to prefill the user dialog with its credential headers.

1. **Open the Users tab** in the Crimson Authorizer panel
2. **Click "Add User"** and enter a name (e.g., "user1", "employee", "tester")
3. **Paste the captured headers** into the "Paste Raw Headers" text area (or use "Paste from Clipboard")
4. **Click "Parse Headers"** to automatically extract header names and values into the parsed headers table
5. Optionally configure session validation, detector rules and match/replace rules on the other tabs of the user dialog
6. **Click "OK"** to save the user, and repeat for each additional user role you want to test

You can also manually add headers by clicking the "Add Header" button in the parsed headers table. Passwords/tokens are masked in the users table.

**Hosts**: Each user has a list of hosts that can receive its credentials. Edit it in the user dialog. If the list is empty, the add-on adds the first host that is in scope or in the allowed hosts, and that receives a request with one of the user's headers. Without a scope or an allowed host, set the host yourself. The status bar names users that have no host.

### Step 3: Log In as Administrator

1. **Log in as an administrator** or high-privilege user (keep all other user sessions alive — do not log out)
2. **Configure ZAP to proxy** this browser session if using a separate window
3. **Verify** you can access privileged endpoints that unprivileged users should not access

### Step 4: Start Authorization Testing

1. **Go to the Results tab** in the Crimson Authorizer panel
2. **Click the "Start" button** — the button will change to "Stop" and testing is now active
3. **Browse the application** as the administrator — click through pages, access sensitive endpoints, view user data, perform actions
4. **Watch for bypasses** — as you browse, Crimson Authorizer automatically:
   - Captures each request you make as the administrator
   - Replays it with each configured user's credentials
   - Replays it without authentication (if "Test unauthenticated access" is enabled)
   - Compares all responses to your admin response
   - Flags any suspicious results in real-time

### Step 5: Review Findings

Results appear in the table as they are discovered:

- **Bypassed** (red) — The unprivileged user or unauthenticated request got the same response as the admin. This is a potential authorization vulnerability.
- **Enforced** (blue) — The server returned a different response (403, 401, different content, etc.). Authorization is working correctly.
- **Undetermined** (yellow) — The plugin cannot determine from the responses alone (including 204 no-content, server errors and network failures). Manual inspection required.
- **Skipped** (grey) — The specified headers were not found in the request, or the message exceeded the size limit.
- **Invalid Session** — The user's session validation check failed; the test was not run.
- **Disabled** — The user is disabled in configuration.

Click any row to view the detailed request/response comparison in the tabs below:
- **Original tab** — Your admin request/response
- **Unauthenticated tab** — The request without authentication (if enabled)
- **User tabs** — The request with each user's credentials

### Step 6: Export and Report

When testing is complete or you've found potential vulnerabilities:
1. **Click "Export"** to save results as CSV or HTML
2. **Right-click any result** to send it to ZAP's Requester tab for manual investigation
3. **Copy URLs** from the context menu for reporting or further testing

## Features

### Authorization Detection

The detection logic compares three aspects of the original (authenticated) response to the test (modified credentials) response:

1. **Status Code Comparison** — Different status codes strongly indicate enforcement:
   - Original: `200 OK`, Test: `403 Forbidden` → **ENFORCED**
   - Original: `200 OK`, Test: `200 OK` → Continue to body comparison

2. **Body Content Comparison** — When status codes match, compare response bodies:
   - Identical bodies with success status (2xx) → **BYPASSED**
   - Identical bodies with error status (4xx/5xx) → **ENFORCED**
   - Different bodies → **UNDETERMINED**
   - **Fuzzy comparison**: Configure a similarity threshold (e.g. 95%) and strip regexes to handle dynamic tokens (CSRF, timestamps, UUIDs) that cause false UNDETERMINED verdicts

3. **Special Handling for 304/204**:
   - `204 No Content`: Skipped by default (configurable in Options); if tested explicitly, returns **Undetermined** because there is no body to compare
   - `304 Not Modified`: Both get 304 → **BYPASSED** (unauth user gets cached access); mixed statuses are compared conservatively
   - Server errors (5xx) and transport/network failures return **Undetermined**, never a false **Enforced** verdict
   - Redirects with different `Location` headers are treated as **Enforced**

### Test Configuration

- **Multiple test users**: Configure users with credential headers, detector rules and match/replace rules
- **Unauthenticated testing**: Test without any authentication
- **Header substitution**: Automatically substitutes user-specific headers (Cookie, Authorization, etc.), with configurable exact/regex header stripping
- **Match/Replace rules**: Per-user transform rules for headers and bodies before replaying (simple and regex support)
- **Smart header injection**: Only tests requests where required headers exist in the original request
- **Session validation**: Configure a validation URL and regex per user to detect expired session tokens; includes a "Test Validation" button, and transient validation/network errors do not produce false `Session Invalid` verdicts
- **Automatic CSRF/dynamic token replacement**: captures CSRF/nonce tokens from each user's token headers/cookies or validation response and substitutes them into replayed queries, headers, cookies and bodies
- **Semantic detection**: response classifier (login/denial/rate-limit/WAF/5xx/network), JSON structural comparison, confidence + reason codes, baseline validity checks
- **Safe-by-default automation**: read-only default, destructive endpoint risk filtering, allowed-host allowlist, request budget, per-run delay, adaptive 429/503 backoff, consent confirmation
- **Coverage & policy**: Coverage tab, expected-access matrix (role/method/endpoint -> ALLOW/DENY), opt-in safe sibling method probing and bounded read-only numeric ID variation
- **Run comparison & reporting**: new/regressed/fixed/open comparison on Load Results, SARIF 2.1.0 and JUnit XML exports (redacted), encrypted AES-GCM user-profile export
- **ZAP user binding**: optional reuse of ZAP Context Users with matching names
- **Scope and safety controls**: Optional in-scope-only enforcement, safe-methods-only mode, and configurable interception filters (URL, headers, response body, methods)`

### Message Viewers

- **Request/Response tabs**: Theme-aware color-coded viewer (adapts to light/dark ZAP themes)
- **Diff highlighting**: Modified/added headers highlighted, removed headers shown in red, changed status lines and body lines highlighted
- **Send to Requester**: Right-click to resend any message in ZAP's Requester tab (with fallback to the Request panel)
- **Copy URL**: Quick URL copying from context menu
- **Draggable user tabs**: Reorder user result tabs (Original and Unauthenticated remain fixed and order is preserved across refreshes)

### Results Table

- **Live results**: Auto-scrolls to new results (click any row to disable)
- **Status summary**: Shows total, enforced, bypassed, undetermined, skipped, invalid-session, disabled counts and active testing state
- **Sortable columns**: Click headers to sort (timestamp, method, URL, original status code/length, per-user status/length)
- **Per-user columns**: Each user gets status and response length columns; URL tooltips show the full URL
- **Status indicators**: Color-coded by enforcement status
- **Filter bar**: Filter results by status (all statuses), in-scope only, and search by method/URL/any status; clear-filters button
- **Re-test**: Right-click any result to re-run the authorization test with fresh credentials
- **Filtered export**: CSV/HTML/JSON export includes only visible filtered results, with timestamps, status codes, lengths, manual verdicts and notes
- **Endpoint grouping**: optional “Group by endpoint” collapses repeated requests with the same method + normalised path template (numeric/UUID segments become `{id}`) and shows a Hits count
- **Manual review**: double-click or use “Edit Verdict & Notes...” to mark results Confirmed / False Positive / Needs Review and add notes
- **Save/Load Results**: toolbar buttons persist and restore complete results (including messages, verdicts and notes) as a JSON file

### Scope and Filtering

- **Interception filters**: Configure URL patterns, methods, headers, and body content to include/exclude
- **File extension exclusions**: Skip static files (js, css, images, etc.)
- **Requester testing**: Optionally include manually sent requests

### Configuration

- **Tools → Options → Crimson Authorizer** (scrollable):
  - Behaviour: skip 204 responses, test unauthenticated access, test Requester requests, only test in-scope URLs, safe methods only, alerts, AND logic for detector rules
  - Request deduplication toggle, body inclusion, and window in seconds
  - Fuzzy body comparison: similarity threshold slider with live value, body strip regexes (default dynamic-token patterns are also applied)
  - Authentication header stripping (exact names and regex patterns, one per line)
  - Maximum message size and result limits
  - File extension exclusions

- **Settings Tab**:
  - Interception Filters editor (URL, regex, headers, response body, methods, scope, ignore OPTIONS)
  - Enforcement Detector editor for unauthenticated rules and AND/OR logic
  - Header stripping lists
  - Full Application Test: selectable request table (search, in-scope filter, select visible/clear), configurable delay between requests, safe-methods-only and skip-logout options, progress and cancel
  - Results toolbar: Save Results / Load Results for full session persistence including messages, verdicts and notes

- **Users Tab**:
  - Add/remove/duplicate/rename test users with duplicate-name validation
  - Masked header values with tooltip; session-validation and rule-count columns
  - Double-click, Edit button, Enter or Delete keyboard shortcuts
  - Tabbed user dialog: Headers (raw paste + parser + manual headers), Session Validation (with Test Validation), Detector Rules, Match/Replace Rules
  - Enable/disable users inline without deleting them
  - Import/export user profiles to JSON with merge/replace/cancel choice

### Actions

- **Start/Stop**: Toggle authorization testing (synchronized with API start/stop)
- **Clear Results**: Remove all stored results and queued-result state (with confirmation)
- **Export**: Export visible/filtered results to CSV, HTML, or JSON in the background with overwrite confirmation
- **Test All URLs**: Jump to the Full Application Test settings and start an in-scope Site Tree test
- **Send to Crimson Authorizer**: Right-click any request in History or Sites tree to test it manually (offers to start testing if inactive and brings the results panel forward)
- **Add Crimson Authorizer Test User**: Right-click any request in History/Sites tree to create a test user prefilled with that request's credential/custom headers
- **Always-visible toolbar**: Start/Stop, Clear, Export and Full Test are available above all tabs; Start automatically switches to Results

### Request Deduplication

SPAs and auto-polling endpoints fire the same request many times. When enabled (default), Crimson Authorizer skips requests it has already tested within a configurable time window (default 5 seconds). The deduplication key is based on method + URL, with an option to include the request body hash.

### ZAP API

The ZAP REST API exposes the following endpoints under `/JSON/crimsonautorize/`:

**Actions**: `start`, `stop`, `clearResults`, `addUser`, `removeUser`, `retest`, `runFullTest`, `cancelFullTest`, `setTestUnauthenticated`, `setEnableAlerts`, `setDeduplicateRequests`, `setDeduplicationWindowMs`, `setDeduplicationIncludeBody`, `setSkipNoContent` (`setIgnore304` alias), `setOnlyInScope`, `setSafeMethodsOnly`, `setTestRequester`, `setUseAndLogic`, `setMaxMessageSizeMb`, `setMaxResults`, `setBodySimilarityThreshold`, `setBodyStripRegexes`, `setAuthHeadersToStrip`, `setAuthHeaderRegexToStrip`, `setExcludeExtensions`, `addUnauthDetectorRule`, `clearUnauthDetectorRules`, `addInterceptionFilter`, `clearInterceptionFilters`

**Views**: `results`, `status`, `users`, `fullTestStatus`, `resultsJson`, `options`

Example:
```
/JSON/crimsonautorize/action/runFullTest/?inScopeOnly=true
/JSON/crimsonautorize/view/fullTestStatus/
/JSON/crimsonautorize/view/resultsJson/
```

### User Profile Import/Export

Export all configured users (including headers, detector rules, match/replace rules, and session validation settings) to a JSON file. Import them back after a ZAP restart to restore a multi-user setup without re-pasting headers.

**Security warning**: The exported file contains live session credentials in plaintext. Store it securely and delete it when no longer needed. Users are never auto-persisted by the plugin — import/export is explicitly opt-in.

## Installation

Pre-built releases are available on the [releases page](https://github.com/crimsonwall/crimsonauthorizer/releases). Download the `.zap` file and install it in ZAP via **File > Load Add-on File...**.

After installation, enable the plugin to access the Crimson Authorizer functionality.

## Building from Source

### Prerequisites

- JDK 17 or later
- Gradle (included with the project)

### Clone and build

```bash
git clone https://github.com/crimsonwall/crimsonauthorizer.git
cd crimsonauthorizer
./gradlew build
```

The built `.zap` file is written to `build/zapAddOn/bin/`.

### Install in ZAP

Once built, install the add-on via **Tools > Manage Add-ons > Load Add-on from File** and select the `.zap` file, or copy it directly to the ZAP `plugin` directory.

## Requirements

- ZAP 2.17.0 or later
- The commonlib add-on (installed automatically as a dependency)

## Tips

- **Disable auto-scroll**: Click any row other than the last one to stop auto-scroll and manually inspect previous results
- **Reorder user tabs**: Drag user tabs to arrange them in your preferred order (Original and Unauthenticated stay fixed)
- **Edit users inline**: Double-click any user in the Users tab to edit their configuration
- **Paste headers**: When adding users, paste raw request headers (e.g., from browser DevTools) and click Parse Headers
- **Scope your testing**: Enable "In Scope Only" in the Results tab to focus testing on relevant URLs
- **Check the status bar**: Shows live counts of enforced, bypassed, and undetermined results
- **Use intercept filters**: Configure filters to exclude noise like health checks or static endpoints
- **Full application test**: Use the API to test all URLs in the Site Tree for comprehensive coverage
- **Keep sessions alive**: Do not terminate sessions or log out after capturing headers — all user sessions must remain active throughout testing
- **Isolate browser sessions**: Configure your browser to forget everything on close, then open the browser, log in, capture credentials, close the browser — repeat for each user account you are going to test
- **Plugin interference**: The plugin can sometimes interfere with navigation. Should this happen, simply disable the plugin, navigate through the problematic area, then enable it again

## How Authorization Detection Works

For each intercepted HTTP request (while testing is enabled):

1. The original authenticated request/response is captured
2. For each enabled test user:
   - A clone of the request is created
   - Configured headers are stripped (Cookie, Authorization, etc.)
   - Match/Replace rules are applied (if configured)
   - User-specific headers are injected
   - The request is sent to the server
   - The response is compared to the original
3. For unauthenticated testing (if enabled):
   - Headers are stripped (no user headers injected)
   - Request is sent and response compared
4. Results are displayed in real time with status indicators

### Enforcement Status Values

| Status | Meaning | Example |
|--------|---------|---------|
| **Enforced** | Authorization properly enforced | Original: `200`, Test: `403` |
| **Bypassed** | Authorization bypass detected | Original: `200`, Test: `200` (same body) |
| **Undetermined** | Cannot determine from responses | Different body content, same status |
| **Disabled** | User is disabled in configuration | User checkbox unchecked |
| **Skipped** | Required headers not present in original | Cookie not in original request |
| **Session Invalid** | User's session token has expired | Validation URL response doesn't match regex |

### What Gets Flagged as Bypassed

The plugin raises a ZAP alert when the worst status across all tests is **BYPASSED**. This happens when:

- The unauthenticated test returns the same successful response as the original
- Any low-privilege user test returns the same successful response as the original
- Both original and test return `304 Not Modified` (unauthorized user gets cached access)

**Note**: By default, authorization bypasses are raised as alerts in ZAP's Alert tree. This behavior can be disabled in the options panel (Tools → Options → Crimson Authorizer → Enable alerts to ZAP). When disabled, bypasses are only shown in the Results table and not registered as ZAP alerts.

## Performance Limits

- Maximum 10,000 results stored (oldest auto-removed when limit reached)
- Maximum message size: 2 MB (configurable, messages larger than this are skipped)
- Maximum pending messages in queue: 2000, and 200 MB in total. The status bar counts requests that were not tested
- Thread pool: 4 worker threads (daemon threads, won't block ZAP shutdown)

## Limitations
- This software comes with no warranty. 
- Manual inspection of all requests and responses recommended.
- Only tests HTTP(S) requests proxied through ZAP (or manually sent via Requester if enabled)
- Injects a header only when the original request has it
- Sends the credentials of a test user only to the hosts in its host list
- Session tokens must be valid for the test to work; validation errors are treated conservatively
- 204 No Content responses are skipped by default (configurable); if tested, they produce `Undetermined`
- State-changing operations (POST/PUT/DELETE/PATCH) may cause side effects during testing — enable "Only test safe methods" for read-only testing; logout/session-destroying paths are skipped by default
- Automatic CSRF token replacement requires either token headers/cookies in the user's configured credentials or a validation/token source URL per user
- With "Only test URLs in ZAP scope" enabled (default), nothing is tested until a context include rule or an allowed host exists
- A GET request with a word such as delete, remove, destroy or revoke in its path or query is destructive. It is not replayed by default
- The status bar counts requests that were not tested because they look destructive
- A full test does not start when "only in scope" is on and no scope or allowed host exists
- Live data that changes on each request, such as totals, gives an undetermined result. Check it by hand
- When a replay body differs from a GET or HEAD baseline, the add-on sends the baseline request one more time with the original credentials

## License

Copyright 2026 crimsonwall.com. Licensed under the Apache License, Version 2.0.

## Contributing

If you encounter issues, please feel free to fix them and submit a pull request. Contributions are welcome.


