# ProctorAudit — Chrome Extension for Proctoring System Security Testing

> **For internal security testing of owned/authorized systems only.**
> Do not use on systems you do not own or have explicit written authorization to test.

---

## Purpose

This extension is a **controlled adversarial testing tool** designed to help security engineers evaluate whether a web-based proctoring or assessment system correctly enforces its integrity rules **on the backend**.

A common mistake in exam/proctoring platforms is to trust client-side signals (tab-switch events, focus loss, fullscreen state) without verifying them server-side. This extension allows a security tester to:

- Observe what browser events the proctoring code monitors
- Suppress those events in a controlled, reversible way
- Simulate different document states (hidden, out-of-focus, no-fullscreen)
- Monitor network calls triggered by integrity violations
- Probe for race conditions in debounced event handlers
- Scan for exposed state variables in the frontend framework

If the backend correctly enforces proctoring rules independently of client signals, these tests will confirm that. If manipulating client-side signals causes the backend to behave as though no violation occurred, that is the vulnerability.

---

## Folder Structure

```
proctor-audit-extension/
├── manifest.json      — MV3 manifest; content script injected at document_start
├── content.js         — Main script (runs in MAIN world); exposes window.__proctorAudit
├── popup.html         — Extension popup UI with toggles and quick-action buttons
├── popup.js           — Popup controller; bridges clicks to page-side API
├── icons/             — Place 16x16, 48x48, 128x128 PNG icons here (optional)
└── README.md          — This file
```

---

## Installation

1. Open Chrome and navigate to `chrome://extensions/`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the `proctor-audit-extension/` folder
5. The extension icon appears in the toolbar

> **Note on icons:** The manifest references `icons/icon16.png`, `icons/icon48.png`, and `icons/icon128.png`. Create an `icons/` folder and add simple PNG images, or remove the `icon` keys from `manifest.json` to use the default Chrome puzzle-piece icon.

---

## Usage

### Via Console (recommended for full control)

Open the target page in Chrome, then open **DevTools → Console** (`F12`).

The global `window.__proctorAudit` object is injected at `document_start` and is immediately available.

```js
// Print all available commands
window.__proctorAudit.help()
```

### Via Popup (quick toggles)

Click the extension icon in the Chrome toolbar for a panel with toggles and buttons.

---

## Module Reference

### Module 1 — Event Instrumentation

Passively tracks all `addEventListener` calls for security-relevant events without modifying their behaviour.

**Tracked events:** `blur`, `focus`, `visibilitychange`, `fullscreenchange`, `keydown`, `contextmenu`, `beforeunload`

```js
// Returns and logs a structured object of all detected listener registrations
window.__proctorAudit.getListeners()
```

**What to look for:**
- How many handlers are registered for `visibilitychange` and `blur`?
- Are they registered on `document`, `window`, or a specific element?
- What stack traces reveal which library/component registered them?

---

### Module 2 — Event Suppression Toggle

Blocks specific events from reaching page listeners. Uses two layers:
- **Layer A**: wraps `dispatchEvent` to intercept programmatic dispatches
- **Layer B**: a capture-phase listener with `stopImmediatePropagation()` to intercept native browser events

All suppression is **disabled by default**.

```js
// Enable suppression
window.__proctorAudit.toggle('visibilitychange', true)
window.__proctorAudit.toggle('blur', true)
window.__proctorAudit.toggle('fullscreenchange', true)

// Disable suppression
window.__proctorAudit.toggle('visibilitychange', false)

// Check current suppression state
window.__proctorAudit.getSuppressions()
```

**Test procedure:**
1. Enable suppression for `visibilitychange` and `blur`
2. Switch to another tab or minimise the browser
3. Check whether the backend logs a violation — it should, if it monitors independently

---

### Module 3 — Browser State Simulation

Overrides browser document properties to return simulated values. Every read of the overridden property is logged to the console.

All simulations are **disabled by default**.

```js
// Simulate document.hidden = true (also affects visibilityState → "hidden")
window.__proctorAudit.simulate('hidden', true)

// Simulate document.hasFocus() returning false
window.__proctorAudit.simulate('hasFocus', false)

// Simulate document.fullscreenElement = null
window.__proctorAudit.simulate('fullscreenElement', null)

// Clear a single simulation
window.__proctorAudit.simulate('hidden', undefined)

// Clear all simulations
window.__proctorAudit.clearSimulations()

// Show active simulations
window.__proctorAudit.getSimulations()
```

**Test procedure:**
1. Enter exam fullscreen mode so the proctoring system thinks everything is normal
2. Simulate `fullscreenElement → null`
3. Observe whether the page code reacts — does it send a violation?
4. Does the backend independently detect the actual fullscreen state, or does it rely on the client reporting it?

---

### Module 4 — Network Monitoring (log only)

Intercepts `fetch` and `XMLHttpRequest` and **logs** all requests. No requests are blocked or modified.

Requests whose URL or body contain a keyword are flagged with `keyword: true` in the log.

**Keywords:** `violation`, `focus`, `fullscreen`, `submit`

```js
// View all logged network requests
window.__proctorAudit.getNetworkLogs()
```

**Test procedure:**
1. Trigger a genuine proctoring violation (switch tabs)
2. Call `getNetworkLogs()` — identify which endpoint receives the violation report and what payload it sends
3. Use that information in your backend security assessment

---

### Module 5 — Reporting

Generates a structured JSON report of everything observed during the test session.

```js
const report = window.__proctorAudit.report()

// Export as JSON string
JSON.stringify(report, null, 2)

// Copy to clipboard
copy(JSON.stringify(report, null, 2))   // works in Chrome DevTools console
```

The report includes:
| Field | Description |
|---|---|
| `meta` | Page URL, timestamp, user agent |
| `listeners` | All detected event listener registrations (Module 1) |
| `suppressions` | Currently active event suppressions (Module 2) |
| `simulations` | Currently active property overrides (Module 3) |
| `networkLogs` | All logged network requests (Module 4) |
| `eventLogs` | Suppressed event log entries |

---

## Typical Test Workflow

```
1. Load extension → navigate to assessment/exam page
2. getListeners()         — document which events are monitored
3. getNetworkLogs()       — identify violation-reporting endpoints and payloads
4. toggle('blur', true)   — suppress blur; switch tabs manually
5. Check backend          — did a violation register without the client event?
6. simulate('hidden', true) — make page think tab is hidden while it is not
7. Check backend          — does it detect the real state independently?
8. report()               — capture findings for the security report
9. Reset All              — restore page to normal state
```

---

## Technical Notes

- **Manifest V3 / `world: MAIN`**: The content script runs in the page's JavaScript environment (not the isolated content-script sandbox), allowing direct access to `window`, `document`, and prototype chains. Requires Chrome 111+.
- **No automatic behaviour**: every module is passive until explicitly invoked. The extension does not break or interfere with any page by default.
- **Non-persistent**: all state is held in memory and cleared on page reload.
- **Chrome 111+** required for `world: "MAIN"` in content script declaration.

---

## Legal & Ethical Notice

This tool is intended **exclusively** for:
- Authorised penetration testing of systems you own or have written permission to test
- Internal security audits by the development/security team of the assessed platform
- CTF (Capture The Flag) challenges
- Academic security research with appropriate ethics approval

Unauthorised use against systems you do not own may violate computer fraud laws including (but not limited to) the Computer Fraud and Abuse Act (CFAA), UK Computer Misuse Act, and equivalent legislation in your jurisdiction.

By using this extension you confirm that you have proper authorisation.
