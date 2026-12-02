// KittyGuard — background service worker
// This file is the heart of the extension. Chrome wakes it up on every
// navigation event, checks the URL, then lets it sleep again.

import { scheduleUpdates, updateBlocklist } from "./updater.js";
import { analyseHostname, SCORES } from "./heuristics.js";

// ─── Blocklist cache ────────────────────────────────────────────────────────
// We store the blocklist as a Set in memory for O(1) lookups.
// Sets are much faster than arrays for "does this item exist?" checks.
// We rebuild it from storage whenever the service worker wakes up.

let blockedDomains = new Set();

async function loadBlocklist() {
  const result = await chrome.storage.local.get("blocklist");

  if (result.blocklist && Array.isArray(result.blocklist)) {
    blockedDomains = new Set(result.blocklist);
    console.log(`[KittyGuard] Blocklist loaded: ${blockedDomains.size} domains`);
  } else {
    // First run — load the bundled seed file and save it to storage
    await seedBlocklistFromBundle();
  }
}

async function seedBlocklistFromBundle() {
  try {
    const url = chrome.runtime.getURL("blocklist.json");
    const response = await fetch(url);
    const data = await response.json();

    blockedDomains = new Set(data.domains);
    await chrome.storage.local.set({ blocklist: data.domains });

    console.log(`[KittyGuard] Seeded blocklist: ${blockedDomains.size} domains`);
  } catch (err) {
    console.error("[KittyGuard] Failed to load blocklist.json:", err);
  }
}

// ─── URL helpers ────────────────────────────────────────────────────────────

function extractHostname(url) {
  try {
    // The URL object does the heavy lifting of parsing for us.
    // e.g. "https://evil.phish.com/fake-login" → "evil.phish.com"
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isBlocked(hostname) {
  if (!hostname) return false;

  // Check exact match first (fast path)
  if (blockedDomains.has(hostname)) return true;

  // Also check if any parent domain is blocked.
  // e.g. if "phish.com" is blocked, "fake.phish.com" should also be blocked.
  const parts = hostname.split(".");
  for (let i = 1; i < parts.length - 1; i++) {
    const parent = parts.slice(i).join(".");
    if (blockedDomains.has(parent)) return true;
  }

  return false;
}

// ─── Allowlist cache ─────────────────────────────────────────────────────────
// User-trusted domains. Stored in chrome.storage, mirrored in memory as a Set.
// Any domain here skips ALL checks — blocklist and heuristics.

let allowedDomains = new Set();

async function loadAllowlist() {
  const result = await chrome.storage.local.get("allowlist");
  allowedDomains = new Set(result.allowlist ?? []);
  console.log(`[KittyGuard] Allowlist loaded: ${allowedDomains.size} domains`);
}

async function addToAllowlist(hostname) {
  allowedDomains.add(hostname);
  await chrome.storage.local.set({ allowlist: Array.from(allowedDomains) });
  console.log(`[KittyGuard] Trusted: ${hostname}`);
}

async function removeFromAllowlist(hostname) {
  allowedDomains.delete(hostname);
  await chrome.storage.local.set({ allowlist: Array.from(allowedDomains) });
  console.log(`[KittyGuard] Untrusted: ${hostname}`);
}

function isAllowed(hostname) {
  if (!hostname) return false;
  // Exact match — we trust the specific domain the user approved
  return allowedDomains.has(hostname);
}

// ─── Badge system ────────────────────────────────────────────────────────────
// Keeps a small state record per tab so the toolbar badge stays accurate
// as the user switches between tabs.
//
// States:  idle | safe | warn | blocked | trusted
// Badge:   (empty) | ✓ green | ! amber | ✗ red | ♥ teal

const TAB_STATES   = {}; // tabId → state string
const TAB_ANALYSIS = {}; // tabId → full analysis object for the risk breakdown panel

const BADGE_CONFIG = {
  idle:    { text: "",  color: "#555566" },
  safe:    { text: "✓", color: "#6bcb77" },
  warn:    { text: "!",  color: "#f0a500" },
  blocked: { text: "✗", color: "#ff6b6b" },
  trusted: { text: "♥", color: "#1d9e75" },
};

function setBadge(tabId, state) {
  TAB_STATES[tabId] = state;
  const cfg = BADGE_CONFIG[state] ?? BADGE_CONFIG.idle;

  chrome.action.setBadgeText(
    { text: cfg.text, tabId },
    () => { if (chrome.runtime.lastError) {} } // suppress errors for closed tabs
  );
  chrome.action.setBadgeBackgroundColor(
    { color: cfg.color, tabId },
    () => { if (chrome.runtime.lastError) {} }
  );
}

// When the user switches to a different tab, re-apply that tab's stored state.
// Without this, the badge would show the last-navigated tab's state globally.
chrome.tabs.onActivated.addListener(({ tabId }) => {
  const state = TAB_STATES[tabId] ?? "idle";
  setBadge(tabId, state);
});

// Clean up state when a tab is closed — prevents the maps from growing forever
chrome.tabs.onRemoved.addListener((tabId) => {
  delete TAB_STATES[tabId];
  delete TAB_ANALYSIS[tabId];
});

// When a tab starts loading, reset it to idle immediately.
// This prevents a stale "safe" badge from briefly showing on a dangerous page.
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId === 0) setBadge(details.tabId, "idle");
});

// ─── Stats logging ───────────────────────────────────────────────────────────
// Every block gets appended to a small log in chrome.storage.
// The popup reads this to show recent activity and a total count.
// We cap the log at 100 entries so storage doesn't grow forever.

const MAX_LOG_ENTRIES = 100;

async function recordBlock(url, reasons, warnOnly, source = "url") {
  const result = await chrome.storage.local.get(["blockLog", "blockCount"]);
  const log    = result.blockLog  ?? [];
  const count  = result.blockCount ?? 0;

  log.unshift({
    url,
    hostname: extractHostname(url),
    reasons,
    warnOnly,
    source,   // "url" = blocklist/heuristics, "content" = DOM scan
    ts: Date.now(),
  });

  await chrome.storage.local.set({
    blockLog:   log.slice(0, MAX_LOG_ENTRIES),
    blockCount: count + 1,
  });
}

// ─── Redirect helper ─────────────────────────────────────────────────────────

function redirectToBlockPage(tabId, blockedUrl, reasons = [], warnOnly = false, source = "url") {
  recordBlock(blockedUrl, reasons, warnOnly, source); // fire-and-forget — don't await
  const params = new URLSearchParams({
    blocked: blockedUrl,
    reasons: reasons.join("||"),   // join multiple reasons with a separator
    warn: warnOnly ? "1" : "0",
  });
  const blockPageUrl = chrome.runtime.getURL("blocked.html") + "?" + params.toString();
  chrome.tabs.update(tabId, { url: blockPageUrl });
}

// ─── Navigation listener ────────────────────────────────────────────────────
// Note: the badge-reset onBeforeNavigate listener above fires first (synchronous)
// then this async one runs the full security check.

chrome.webNavigation.onCommitted.addListener(async (details) => {
  // Only check main frame navigations (not iframes, scripts, images etc.)
  if (details.frameId !== 0) return;

  const hostname = extractHostname(details.url);

  // Skip chrome:// pages, extension pages, new tab, etc.
  if (!hostname || details.url.startsWith("chrome")) return;

  // Skip if the user clicked "proceed anyway" on the block page
  if (details.url.includes("kittyguard_bypass=1")) {
    setBadge(details.tabId, "warn");
    TAB_ANALYSIS[details.tabId] = { state: "bypassed", hostname, checks: [] };
    return;
  }

  // Trusted domain — show the heart badge and skip all checks
  if (isAllowed(hostname)) {
    setBadge(details.tabId, "trusted");
    TAB_ANALYSIS[details.tabId] = { state: "trusted", hostname, checks: [] };
    return;
  }

  // Read user settings — respect toggles set in the popup
  const settings = await chrome.storage.local.get([
    "settingBlocklist", "settingHeuristics", "settingWarnOnly"
  ]);
  const useBlocklist  = settings.settingBlocklist  ?? true;
  const useHeuristics = settings.settingHeuristics ?? true;
  const warnOnlyMode  = settings.settingWarnOnly   ?? false;

  // Build a checks array — one entry per check run, so popup can show breakdown
  const checks = [];

  if (useBlocklist) {
    const hit = isBlocked(hostname);
    checks.push({ name: "Threat feed blocklist", score: hit ? 100 : 0, hit });
    if (hit) {
      setBadge(details.tabId, "blocked");
      TAB_ANALYSIS[details.tabId] = { state: "blocked", hostname, score: 100, checks };
      redirectToBlockPage(details.tabId, details.url, ["On threat feed blocklist"], warnOnlyMode);
      return;
    }
  }

  if (useHeuristics) {
    const analysis          = analyseHostname(hostname);
    const effectiveVerdict  = warnOnlyMode && analysis.verdict === "block" ? "warn" : analysis.verdict;

    // Add individual heuristic findings to the checks array
    analysis.reasons.forEach(reason => {
      checks.push({ name: reason, score: "partial", hit: true });
    });
    checks.push({
      name:  "Heuristic total score",
      score: analysis.score,
      hit:   analysis.verdict !== "allow",
    });

    if (effectiveVerdict === "block") {
      console.warn(`[KittyGuard] Heuristic block: ${hostname} (score ${analysis.score})`);
      setBadge(details.tabId, "blocked");
      TAB_ANALYSIS[details.tabId] = { state: "blocked", hostname, score: analysis.score, checks };
      redirectToBlockPage(details.tabId, details.url, analysis.reasons, false);
      return;
    }

    if (effectiveVerdict === "warn") {
      console.info(`[KittyGuard] Heuristic warn: ${hostname} (score ${analysis.score})`);
      setBadge(details.tabId, "warn");
      TAB_ANALYSIS[details.tabId] = { state: "warned", hostname, score: analysis.score, checks };
      redirectToBlockPage(details.tabId, details.url, analysis.reasons, true);
      return;
    }

    // Passed heuristics — record the clean score too
    checks.push({ name: "All heuristic checks passed", score: 0, hit: false });
  }

  // Passed all checks — safe
  setBadge(details.tabId, "safe");
  TAB_ANALYSIS[details.tabId] = { state: "safe", hostname, score: 0, checks };
});

// ─── Startup ────────────────────────────────────────────────────────────────
// Service workers can be killed and restarted by Chrome at any time.
// We load the blocklist every time the worker starts up.

loadBlocklist();
loadAllowlist();
scheduleUpdates();

// On first install: load the seed file immediately, then kick off
// a real feed fetch so the list is fresh within the first minute.
chrome.runtime.onInstalled.addListener((details) => {
  loadBlocklist();
  if (details.reason === "install") {
    updateBlocklist();
  }
});

// ─── Content scan handler ─────────────────────────────────────────────────────
// Extracted into its own async function so we can use await freely.
// Called from the message listener below, which cannot itself be async
// without breaking the sendResponse return-true pattern.

async function handleContentScanResult({ hostname, url, score, reasons }) {
  // Skip if already trusted
  if (isAllowed(hostname)) return;

  // Respect the content scanning toggle
  const { settingContent } = await chrome.storage.local.get("settingContent");
  if (settingContent === false) return;

  const CONTENT_BLOCK_SCORE = 80;
  const CONTENT_WARN_SCORE  = 40;

  const { settingWarnOnly } = await chrome.storage.local.get("settingWarnOnly");
  const warnOnly = settingWarnOnly ?? false;

  const contentChecks = reasons.map(r => ({ name: r, score: "partial", hit: true }));
  contentChecks.push({ name: "DOM content scan total", score, hit: true });

  if (score >= CONTENT_BLOCK_SCORE && !warnOnly) {
    console.warn(`[KittyGuard] Content scan block: ${hostname} (score ${score})`);
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && extractHostname(tab.url) === hostname) {
      TAB_ANALYSIS[tab.id] = { state: "blocked", hostname, score, checks: contentChecks, source: "content" };
      setBadge(tab.id, "blocked");
      recordBlock(url, reasons, false, "content");
      redirectToBlockPage(tab.id, url, reasons, false);
    }
  } else if (score >= CONTENT_WARN_SCORE) {
    console.info(`[KittyGuard] Content scan warn: ${hostname} (score ${score})`);
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && extractHostname(tab.url) === hostname) {
      TAB_ANALYSIS[tab.id] = { state: "warned", hostname, score, checks: contentChecks, source: "content" };
      setBadge(tab.id, "warn");
      recordBlock(url, reasons, true, "content");
      redirectToBlockPage(tab.id, url, reasons, true);
    }
  }
}

// When updater.js finishes a fetch, reload the in-memory Set
// so new blocks take effect without a full extension restart.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "BLOCKLIST_UPDATED") {
    loadBlocklist();
  }
  if (msg.type === "FORCE_UPDATE") {
    updateBlocklist();
  }
  // Sent from content.js after scanning a loaded page
  if (msg.type === "CONTENT_SCAN_RESULT") {
    handleContentScanResult(msg); // async — fire and forget
    return;
  }

  // Sent from popup.js to get the current tab's risk breakdown
  if (msg.type === "GET_TAB_ANALYSIS") {
    chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
      const analysis = tab ? (TAB_ANALYSIS[tab.id] ?? null) : null;
      sendResponse({ analysis });
    });
    return true; // keep channel open for async response
  }

  // Sent from blocked.html when user clicks "Trust this site"
  if (msg.type === "TRUST_DOMAIN" && msg.hostname) {
    addToAllowlist(msg.hostname).then(() => sendResponse({ ok: true }));
    return true; // keep message channel open for async response
  }
  // Sent from popup.html when user removes a trusted site
  if (msg.type === "UNTRUST_DOMAIN" && msg.hostname) {
    removeFromAllowlist(msg.hostname).then(() => sendResponse({ ok: true }));
    return true;
  }
});