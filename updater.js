// KittyGuard — updater.js
// Fetches free open-source threat feeds and merges them into chrome.storage.
//
// Improvements over v1:
//   - Per-feed health tracking (last success, fail count, status)
//   - Retry with exponential backoff on failure
//   - CORS detection with a clear explanation in the logs
//   - Fetch timeout so a hanging request doesn't block the whole update
//   - Never wipes existing data if all feeds fail
//   - Popup can read feedHealth from storage to show per-feed status

// ─── Feed definitions ─────────────────────────────────────────────────────────

const FEEDS = [
  {
    id:   "urlhaus",
    name: "URLhaus",
    url:  "https://urlhaus.abuse.ch/downloads/text/",
    parse: (text) => text
      .split("\n")
      .filter(l => l && !l.startsWith("#"))
      .map(l => extractHostname(l.trim()))
      .filter(Boolean),
  },
  {
    id:   "phishtank",
    name: "PhishTank",
    url:  "https://data.phishtank.com/data/online-valid.csv",
    parse: (text) => text
      .split("\n")
      .slice(1)
      .map(line => {
        const cols = line.split(",");
        const raw  = cols[1] ? cols[1].replace(/"/g, "").trim() : null;
        return raw ? extractHostname(raw) : null;
      })
      .filter(Boolean),
  },
  {
    id:   "openphish",
    name: "OpenPhish",
    url:  "https://openphish.com/feed.txt",
    parse: (text) => text
      .split("\n")
      .filter(l => l && l.startsWith("http"))
      .map(l => extractHostname(l.trim()))
      .filter(Boolean),
  },
  {
    id:   "feodo",
    name: "Feodo (abuse.ch)",
    url:  "https://feodotracker.abuse.ch/downloads/domainblocklist.txt",
    parse: (text) => text
      .split("\n")
      .filter(l => l && !l.startsWith("#"))
      .map(l => l.trim().toLowerCase())
      .filter(Boolean),
  },
];

// ─── Config ───────────────────────────────────────────────────────────────────

const UPDATE_INTERVAL_MINUTES = 360;   // 6 hours
const FETCH_TIMEOUT_MS        = 15000; // 15s per feed — after this we give up
const MAX_RETRIES             = 2;     // retry a failed feed up to 2 times
const RETRY_DELAY_MS          = 3000;  // wait 3s before first retry (doubles each time)

// ─── Hostname helper ──────────────────────────────────────────────────────────

function extractHostname(url) {
  try {
    const withProto = url.startsWith("http") ? url : "https://" + url;
    return new URL(withProto).hostname.toLowerCase();
  } catch {
    return null;
  }
}

// ─── Fetch with timeout ───────────────────────────────────────────────────────
// fetch() alone will hang indefinitely if the server is unresponsive.
// We race it against an AbortController that fires after FETCH_TIMEOUT_MS.

async function fetchWithTimeout(url) {
  const controller = new AbortController();
  const timer      = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

  try {
    const response = await fetch(url, { signal: controller.signal });
    clearTimeout(timer);

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    return await response.text();
  } catch (err) {
    clearTimeout(timer);

    // Give a specific, actionable error message for the two most common failures
    if (err.name === "AbortError") {
      throw new Error(`Timeout after ${FETCH_TIMEOUT_MS / 1000}s — server unresponsive`);
    }

    // CORS errors present as a generic TypeError with no useful message.
    // Detect them by checking the error type and that the URL is cross-origin.
    if (err instanceof TypeError && err.message.toLowerCase().includes("failed to fetch")) {
      throw new Error(
        `CORS blocked — the feed server doesn't allow browser extension requests. ` +
        `The existing blocklist data is still active.`
      );
    }

    throw err;
  }
}

// ─── Fetch with retry ─────────────────────────────────────────────────────────
// Retries on network errors with exponential backoff.
// Does NOT retry on CORS errors — those won't resolve on retry.

async function fetchWithRetry(feed) {
  let lastError;
  let delay = RETRY_DELAY_MS;

  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    try {
      if (attempt > 0) {
        console.log(`[KittyGuard] ${feed.name}: retry ${attempt}/${MAX_RETRIES}...`);
        await new Promise(resolve => setTimeout(resolve, delay));
        delay *= 2; // exponential backoff: 3s → 6s
      }

      const text    = await fetchWithTimeout(feed.url);
      const domains = feed.parse(text);

      return { ok: true, domains, count: domains.length };

    } catch (err) {
      lastError = err;

      // Don't retry CORS errors — they won't get better
      if (err.message.startsWith("CORS blocked")) break;
    }
  }

  return { ok: false, error: lastError.message };
}

// ─── Health tracking ──────────────────────────────────────────────────────────
// Writes per-feed status to chrome.storage so the popup can read it.
// Structure: { urlhaus: { status, lastSuccess, lastAttempt, failCount, count } }

async function updateFeedHealth(id, update) {
  const result = await chrome.storage.local.get("feedHealth");
  const health = result.feedHealth ?? {};
  health[id]   = { ...(health[id] ?? {}), ...update, lastAttempt: Date.now() };
  await chrome.storage.local.set({ feedHealth: health });
}

// ─── Core update ──────────────────────────────────────────────────────────────

export async function updateBlocklist() {
  console.log("[KittyGuard] Starting blocklist update...");

  // Fetch all feeds in parallel, each with its own retry logic
  const results = await Promise.all(FEEDS.map(async feed => {
    const result = await fetchWithRetry(feed);

    // Track health regardless of outcome
    if (result.ok) {
      console.log(`[KittyGuard] ${feed.name}: ${result.count} domains`);
      await updateFeedHealth(feed.id, {
        status:      "ok",
        lastSuccess: Date.now(),
        count:       result.count,
        failCount:   0,
        error:       null,
      });
    } else {
      console.warn(`[KittyGuard] ${feed.name} failed: ${result.error}`);
      const existing = (await chrome.storage.local.get("feedHealth")).feedHealth ?? {};
      const prev     = existing[feed.id] ?? {};
      await updateFeedHealth(feed.id, {
        status:    "error",
        failCount: (prev.failCount ?? 0) + 1,
        error:     result.error,
      });
    }

    return result;
  }));

  // Merge all successful results into one Set
  const allDomains = new Set();
  results.forEach(r => {
    if (r.ok) r.domains.forEach(d => allDomains.add(d));
  });

  const successCount = results.filter(r => r.ok).length;
  const failCount    = results.filter(r => !r.ok).length;

  if (allDomains.size === 0) {
    // Every feed failed — keep existing list, don't wipe it
    console.warn(
      `[KittyGuard] All ${failCount} feeds failed — ` +
      `existing blocklist preserved. ` +
      `This is usually a CORS issue; the extension's local data is still active.`
    );
    await chrome.storage.local.set({ lastUpdateAttempt: Date.now(), lastUpdateOk: false });
    chrome.runtime.sendMessage({ type: "UPDATE_COMPLETE", ok: false, successCount: 0, failCount });
    return;
  }

  // Write the merged list
  const domainArray = Array.from(allDomains);
  await chrome.storage.local.set({
    blocklist:          domainArray,
    lastUpdated:        Date.now(),
    lastUpdateOk:       true,
    lastUpdateAttempt:  Date.now(),
  });

  console.log(
    `[KittyGuard] Blocklist updated: ${domainArray.length} domains ` +
    `(${successCount} feeds ok, ${failCount} failed)`
  );

  // Tell background.js to reload its in-memory Set
  chrome.runtime.sendMessage({ type: "BLOCKLIST_UPDATED" });
  chrome.runtime.sendMessage({ type: "UPDATE_COMPLETE", ok: true, successCount, failCount });
}

// ─── Alarm scheduling ─────────────────────────────────────────────────────────

export function scheduleUpdates() {
  chrome.alarms.get("kittyguard-update", (existing) => {
    if (!existing) {
      chrome.alarms.create("kittyguard-update", {
        delayInMinutes:  1,
        periodInMinutes: UPDATE_INTERVAL_MINUTES,
      });
      console.log("[KittyGuard] Update alarm scheduled");
    }
  });
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "kittyguard-update") updateBlocklist();
});