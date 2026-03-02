/**
 * ProctorAudit - Security Testing Content Script
 * ================================================
 * For internal security testing of owned systems only.
 * DO NOT use on systems you do not own or have explicit written authorization to test.
 *
 * What this does:
 *
 *   1. LOGGING — Always active. Intercepts every addEventListener call and logs
 *      it to the console when the event type is security-relevant.
 *
 *   2. SUPPRESSION — ON by default. Blocks proctoring-relevant events from
 *      reaching the proctoring listeners. Smart rules applied per event type:
 *
 *      visibilitychange  → always blocked (tab hidden detection)
 *      fullscreenchange  → always blocked (exit fullscreen detection)
 *      contextmenu       → always blocked (right-click detection)
 *      beforeunload      → always blocked (page leave detection)
 *
 *      blur / focus      → blocked ONLY when firing on the WINDOW itself
 *                          (tab switch detection). Element-level blur/focus
 *                          (clicking inputs, modals, dropdowns) passes through
 *                          normally so the page UI keeps working.
 *
 *      keydown           → blocked ONLY for suspicious key combos used by
 *                          proctoring to detect devtools/tab switching:
 *                          F12, Ctrl+Shift+I, Ctrl+Shift+J, Ctrl+U,
 *                          Alt+Tab, Escape (fullscreen exit).
 *                          Normal typing is never blocked.
 *
 *   Toggle via popup or console:
 *     window.__proctorAudit.setActive(true/false)
 *     window.__proctorAudit.isActive()
 *
 * @version 4.1.0
 */

(function () {
  'use strict';

  // ── Prevent double-injection ──────────────────────────────────────────────
  if (window.__proctorAudit) {
    return;
  }

  // ── Event types we LOG (addEventListener tracking) ────────────────────────
  const LOGGED_EVENTS = [
    'blur',
    'focus',
    'visibilitychange',
    'fullscreenchange',
    'keydown',
    'contextmenu',
    'beforeunload',
  ];

  // ── Events blocked completely (no smart filtering needed) ─────────────────
  const FULLY_BLOCKED = [
    'visibilitychange',
    'fullscreenchange',
    'contextmenu',
    'beforeunload',
  ];

  // ── Suspicious key combos that proctoring systems detect ──────────────────
  // Only these are blocked. Normal typing (letters, numbers etc.) passes through.
  function isSuspiciousKey(e) {
    const key  = e.key;
    const ctrl = e.ctrlKey || e.metaKey;
    const shift = e.shiftKey;
    const alt  = e.altKey;
    return (
      key === 'F12'                           ||  // devtools
      (ctrl && shift && key === 'I')          ||  // devtools
      (ctrl && shift && key === 'J')          ||  // devtools console
      (ctrl && key === 'u')                   ||  // view source
      (ctrl && key === 'U')                   ||  // view source
      (alt  && key === 'Tab')                 ||  // tab switch (OS level)
      key === 'Escape'                            // exit fullscreen
    );
  }

  // ── Internal state ────────────────────────────────────────────────────────
  let _active          = true;
  const _listenerLog   = [];
  const _suppressedLog = [];

  // ── LAYER A: wrap dispatchEvent ───────────────────────────────────────────
  // Blocks programmatic dispatchEvent for fully-blocked event types only.
  const _origDispatch = EventTarget.prototype.dispatchEvent;

  EventTarget.prototype.dispatchEvent = function (event) {
    if (_active && FULLY_BLOCKED.includes(event.type)) {
      _suppressedLog.push({
        layer     : 'dispatchEvent',
        event     : event.type,
        targetType: this?.constructor?.name ?? 'Unknown',
        time      : new Date().toISOString(),
      });
      console.warn(
        `%c[ProctorAudit] BLOCKED dispatchEvent("${event.type}")`,
        'color:#f38ba8;font-weight:bold'
      );
      return false;
    }
    return _origDispatch.call(this, event);
  };

  // ── LAYER B: capture-phase blockers ──────────────────────────────────────

  // B1 — Fully blocked events (visibilitychange, fullscreenchange, contextmenu, beforeunload)
  FULLY_BLOCKED.forEach(eventType => {
    const target = (eventType === 'beforeunload') ? window : document;

    target.addEventListener(
      eventType,
      function (e) {
        if (!_active) return;
        e.stopImmediatePropagation();
        _suppressedLog.push({ layer: 'capture', event: eventType, time: new Date().toISOString() });
        console.warn(
          `%c[ProctorAudit] BLOCKED "${eventType}"`,
          'color:#f38ba8;font-weight:bold'
        );
      },
      { capture: true }
    );
  });

  // B2 — blur / focus: only block when the event target IS the window
  //      (= tab switch). Element-level focus/blur passes through so UI works.
  ['blur', 'focus'].forEach(eventType => {
    window.addEventListener(
      eventType,
      function (e) {
        if (!_active) return;
        // e.target is the element that lost/gained focus.
        // When the entire tab/window loses focus, target is the window itself.
        if (e.target !== window) return;  // element-level → let it through

        e.stopImmediatePropagation();
        _suppressedLog.push({ layer: 'capture', event: eventType, time: new Date().toISOString() });
        console.warn(
          `%c[ProctorAudit] BLOCKED window "${eventType}" (tab switch)`,
          'color:#f38ba8;font-weight:bold'
        );
      },
      { capture: true }
    );
  });

  // B3 — keydown: only block suspicious key combos, let normal typing through
  document.addEventListener(
    'keydown',
    function (e) {
      if (!_active) return;
      if (!isSuspiciousKey(e)) return;  // normal keystroke → let it through

      e.stopImmediatePropagation();
      _suppressedLog.push({ layer: 'capture', event: `keydown(${e.key})`, time: new Date().toISOString() });
      console.warn(
        `%c[ProctorAudit] BLOCKED keydown("${e.key}")`,
        'color:#f38ba8;font-weight:bold'
      );
    },
    { capture: true }
  );

  // ── LOGGING: wrap addEventListener ────────────────────────────────────────
  // Always active regardless of _active flag. Purely observational.
  const _origAdd = EventTarget.prototype.addEventListener;

  EventTarget.prototype.addEventListener = function (type, listener, options) {
    if (LOGGED_EVENTS.includes(type)) {

      let stack = 'unavailable';
      try {
        stack = new Error()
          .stack
          .split('\n')
          .slice(3, 6)
          .map(l => l.trim())
          .join(' | ');
      } catch (_) {}

      _listenerLog.push({
        event      : type,
        targetType : this?.constructor?.name ?? 'Unknown',
        options    : options ?? null,
        stack      : stack,
        time       : new Date().toISOString(),
      });

      console.info(
        `%c[ProctorAudit] Detected addEventListener("${type}")%c on ${this?.constructor?.name ?? 'Unknown'}`,
        'color:#00e5ff;font-weight:bold',
        'color:#9399b2'
      );
      console.info('  registered from:', stack);
    }

    return _origAdd.call(this, type, listener, options);
  };

  // ── Public API ────────────────────────────────────────────────────────────

  window.__proctorAudit = Object.freeze({

    /** Turn suppression ON (true) or OFF (false). Logging always runs. */
    setActive(bool) {
      _active = Boolean(bool);
      const status = _active ? 'ON  — events are being suppressed' : 'OFF — events are flowing normally';
      console.info(
        `%c[ProctorAudit] Suppression ${status}`,
        `color:${_active ? '#a6e3a1' : '#f9a825'};font-weight:bold`
      );
    },

    /** Returns true if suppression is currently ON. */
    isActive() {
      return _active;
    },

    /** List all addEventListener registrations detected. */
    getListeners() {
      console.group(`[ProctorAudit] Detected Listeners (${_listenerLog.length} total)`);
      _listenerLog.forEach((e, i) => {
        console.info(`${i + 1}. "${e.event}" on ${e.targetType} @ ${e.time}`);
        console.info('   from:', e.stack);
      });
      if (_listenerLog.length === 0) console.info('None detected yet.');
      console.groupEnd();
      return [..._listenerLog];
    },

    /** List all events that were blocked. */
    getSuppressedLog() {
      console.group(`[ProctorAudit] Blocked Events (${_suppressedLog.length} total)`);
      _suppressedLog.forEach((e, i) => {
        console.info(`${i + 1}. [${e.layer}] "${e.event}" @ ${e.time}`);
      });
      if (_suppressedLog.length === 0) console.info('None blocked yet.');
      console.groupEnd();
      return [..._suppressedLog];
    },

    /** Export both logs as JSON. */
    exportLog() {
      return { listeners: [..._listenerLog], suppressed: [..._suppressedLog] };
    },

  });

  // ── Startup banner ────────────────────────────────────────────────────────
  console.info(
    '%c[ProctorAudit] Active — suppression ON, logging ON',
    'background:#1a1a2e;color:#00e5ff;font-weight:bold;padding:2px 6px;border-radius:3px'
  );
  console.info('[ProctorAudit] Suppressed events: ' + LOGGED_EVENTS.join(', '));
  console.warn('[ProctorAudit] FOR INTERNAL SECURITY TESTING OF OWNED SYSTEMS ONLY.');

})();
