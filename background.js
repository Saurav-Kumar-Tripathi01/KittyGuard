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

// ─── Stats logging ───────────────────────────────────────────────────────────
// Every block gets appended to a small log in chrome.storage.
// The popup reads this to show recent activity and a total count.
// We cap the log at 100 entries so storage doesn't grow forever.

const MAX_LOG_ENTRIES = 100;

async function recordBlock(url, reasons, warnOnly) {
  const result = await chrome.storage.local.get(["blockLog", "blockCount"]);
  const log    = result.blockLog  ?? [];
  const count  = result.blockCount ?? 0;

  log.unshift({
    url,
    hostname: extractHostname(url),
    reasons,
    warnOnly,
    ts: Date.now(),
  });

  await chrome.storage.local.set({
    blockLog:   log.slice(0, MAX_LOG_ENTRIES),
    blockCount: count + 1,
  });
}

// ─── Redirect helper ─────────────────────────────────────────────────────────

function redirectToBlockPage(tabId, blockedUrl, reasons = [], warnOnly = false) {
  recordBlock(blockedUrl, reasons, warnOnly); // fire-and-forget — don't await
  const params = new URLSearchParams({
    blocked: blockedUrl,
    reasons: reasons.join("||"),   // join multiple reasons with a separator
    warn: warnOnly ? "1" : "0",
  });
  const blockPageUrl = chrome.runtime.getURL("blocked.html") + "?" + params.toString();
  chrome.tabs.update(tabId, { url: blockPageUrl });
}

// ─── Navigation listener ────────────────────────────────────────────────────

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only check main frame navigations (not iframes, scripts, images etc.)
  if (details.frameId !== 0) return;

  const hostname = extractHostname(details.url);

  // Skip chrome:// pages, extension pages, new tab, etc.
  if (!hostname || details.url.startsWith("chrome")) return;

  // Skip if the user clicked "proceed anyway" on the block page
  if (details.url.includes("kittyguard_bypass=1")) return;

  // Read user settings — respect toggles set in the popup
  const settings = await chrome.storage.local.get([
    "settingBlocklist", "settingHeuristics", "settingWarnOnly"
  ]);
  const useBlocklist  = settings.settingBlocklist  ?? true;
  const useHeuristics = settings.settingHeuristics ?? true;
  const warnOnlyMode  = settings.settingWarnOnly   ?? false;

  if (useBlocklist && isBlocked(hostname)) {
    console.warn(`[KittyGuard] Blocklist hit: ${hostname}`);
    redirectToBlockPage(details.tabId, details.url, ["On threat feed blocklist"], warnOnlyMode);
    return;
  }

  if (useHeuristics) {
    const analysis = analyseHostname(hostname);
    const effectiveVerdict = warnOnlyMode && analysis.verdict === "block" ? "warn" : analysis.verdict;

    if (effectiveVerdict === "block") {
      console.warn(`[KittyGuard] Heuristic block: ${hostname} (score ${analysis.score})`);
      redirectToBlockPage(details.tabId, details.url, analysis.reasons, false);
    } else if (effectiveVerdict === "warn") {
      console.info(`[KittyGuard] Heuristic warn: ${hostname} (score ${analysis.score})`);
      redirectToBlockPage(details.tabId, details.url, analysis.reasons, true);
    }
  }
});

// ─── Startup ────────────────────────────────────────────────────────────────
// Service workers can be killed and restarted by Chrome at any time.
// We load the blocklist every time the worker starts up.

loadBlocklist();
scheduleUpdates();

// On first install: load the seed file immediately, then kick off
// a real feed fetch so the list is fresh within the first minute.
chrome.runtime.onInstalled.addListener((details) => {
  loadBlocklist();
  if (details.reason === "install") {
    updateBlocklist();
  }
});

// When updater.js finishes a fetch, reload the in-memory Set
// so new blocks take effect without a full extension restart.
chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === "BLOCKLIST_UPDATED") {
    loadBlocklist();
  }
  if (msg.type === "FORCE_UPDATE") {
    updateBlocklist();
  }
});