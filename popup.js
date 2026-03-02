/**
 * ProctorAudit — Popup Controller
 * For internal security testing of owned systems only.
 */

'use strict';

const logEl  = document.getElementById('status-log');
const badge  = document.getElementById('status-badge');
const toggle = document.getElementById('master-toggle');

// ── Helpers ──────────────────────────────────────────────────────────────────

function log(msg) {
  const ts = new Date().toLocaleTimeString();
  logEl.textContent += `\n[${ts}] ${msg}`;
  logEl.scrollTop = logEl.scrollHeight;
}

function updateBadge(active) {
  if (active) {
    badge.textContent = '● SUPPRESSION ON';
    badge.className = 'badge-on';
  } else {
    badge.textContent = '○ SUPPRESSION OFF';
    badge.className = 'badge-off';
  }
}

async function runInPage(code) {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id) { log('ERROR: No active tab.'); return null; }
    const results = await chrome.scripting.executeScript({
      target : { tabId: tab.id },
      world  : 'MAIN',
      func   : (c) => { try { return eval(c); } catch (e) { return `ERROR: ${e.message}`; } },
      args   : [code],
    });
    return results?.[0]?.result ?? null;
  } catch (err) {
    log(`Error: ${err.message}`);
    return null;
  }
}

// ── On popup open: sync toggle state with what the page currently has ────────

(async () => {
  const active = await runInPage(`window.__proctorAudit.isActive()`);
  if (typeof active === 'boolean') {
    toggle.checked = active;
    updateBadge(active);
  }
})();

// ── Master ON/OFF toggle ──────────────────────────────────────────────────────

toggle.addEventListener('change', async () => {
  const active = toggle.checked;
  await runInPage(`window.__proctorAudit.setActive(${active})`);
  updateBadge(active);
  log(`Suppression turned ${active ? 'ON' : 'OFF'}`);
});

// ── Log buttons ──────────────────────────────────────────────────────────────

document.getElementById('btn-listeners').addEventListener('click', async () => {
  const result = await runInPage(`window.__proctorAudit.getListeners()`);
  const count  = Array.isArray(result) ? result.length : '?';
  log(`Detected listeners: ${count} — see Console`);
});

document.getElementById('btn-suppressed').addEventListener('click', async () => {
  const result = await runInPage(`window.__proctorAudit.getSuppressedLog()`);
  const count  = Array.isArray(result) ? result.length : '?';
  log(`Blocked events: ${count} — see Console`);
});
