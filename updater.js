// KittyGuard — updater.js
// Fetches free, open-source threat intel feeds and merges them into
// the local blocklist in chrome.storage. No API keys. No accounts. No cost.
//
// Called from background.js in two situations:
//   1. On extension install (first run)
//   2. Every 6 hours via a chrome.alarms schedule

// ─── Feed definitions ────────────────────────────────────────────────────────
// Each feed has a URL, a format, and a parser function that returns
// an array of hostnames. Adding a new feed = adding one entry here.

const FEEDS = [
  {
    name: "URLhaus (abuse.ch)",
    // Plain text list — one URL per line, lines starting with # are comments
    url: "https://urlhaus.abuse.ch/downloads/text/",
    format: "text",
    parse: (text) => {
      return text
        .split("\n")
        .filter(line => line && !line.startsWith("#"))
        .map(line => extractHostname(line.trim()))
        .filter(Boolean);
    }
  },
  {
    name: "PhishTank",
    // CSV format — column 2 (index 1) is the phishing URL
    // Note: PhishTank offers a JSON API but requires a free API key.
    // This CSV endpoint is fully open with no key required.
    url: "https://data.phishtank.com/data/online-valid.csv",
    format: "text",
    parse: (text) => {
      const lines = text.split("\n").slice(1); // skip header row
      return lines
        .map(line => {
          const cols = line.split(",");
          // URL is the second column, may be quoted
          const raw = cols[1] ? cols[1].replace(/"/g, "").trim() : null;
          return raw ? extractHostname(raw) : null;
        })
        .filter(Boolean);
    }
  },
  {
    name: "OpenPhish",
    // Plain text list — one phishing URL per line
    url: "https://openphish.com/feed.txt",
    format: "text",
    parse: (text) => {
      return text
        .split("\n")
        .filter(line => line && line.startsWith("http"))
        .map(line => extractHostname(line.trim()))
        .filter(Boolean);
    }
  },
  {
    name: "abuse.ch botnet C2",
    // Plain text — one domain/IP per line, # = comment
    url: "https://feodotracker.abuse.ch/downloads/domainblocklist.txt",
    format: "text",
    parse: (text) => {
      return text
        .split("\n")
        .filter(line => line && !line.startsWith("#"))
        .map(line => line.trim().toLowerCase())
        .filter(line => line.length > 0);
    }
  }
];

// How often to refresh (in minutes). 6 hours is a good balance —
// frequent enough to catch new threats, not so frequent it drains battery.
const UPDATE_INTERVAL_MINUTES = 360;

// ─── Hostname extraction ─────────────────────────────────────────────────────

function extractHostname(url) {
  try {
    // Handle bare domains (no protocol) by adding https:// first
    const withProto = url.startsWith("http") ? url : "https://" + url;
    return new URL(withProto).hostname.toLowerCase();
  } catch {
    return null;
  }
}

// ─── Core update logic ───────────────────────────────────────────────────────

async function updateBlocklist() {
  console.log("[KittyGuard] Starting blocklist update...");

  const results = await Promise.allSettled(
    FEEDS.map(feed => fetchFeed(feed))
  );

  // Collect all hostnames from successful fetches
  const allDomains = new Set();

  results.forEach((result, i) => {
    if (result.status === "fulfilled") {
      const domains = result.value;
      domains.forEach(d => allDomains.add(d));
      console.log(`[KittyGuard] ${FEEDS[i].name}: ${domains.length} domains`);
    } else {
      // One feed failing shouldn't break the whole update.
      // Log it and move on — the old data stays in storage.
      console.warn(`[KittyGuard] ${FEEDS[i].name} failed:`, result.reason);
    }
  });

  if (allDomains.size === 0) {
    console.warn("[KittyGuard] Update produced 0 domains — keeping existing list");
    return;
  }

  // Persist to storage as an array (Sets aren't JSON-serialisable)
  const domainArray = Array.from(allDomains);
  await chrome.storage.local.set({
    blocklist: domainArray,
    lastUpdated: Date.now()
  });

  console.log(`[KittyGuard] Blocklist updated: ${domainArray.length} total domains`);

  // Notify background.js to reload its in-memory Set
  chrome.runtime.sendMessage({ type: "BLOCKLIST_UPDATED" });
}

async function fetchFeed(feed) {
  const response = await fetch(feed.url);

  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from ${feed.url}`);
  }

  const text = await response.text();
  return feed.parse(text);
}

// ─── Alarm scheduling ────────────────────────────────────────────────────────
// chrome.alarms wakes the service worker on a schedule even when the
// browser is idle. Without this, the service worker would only run when
// the user is actively navigating — feeds would never refresh.

export function scheduleUpdates() {
  // Create the alarm if it doesn't already exist.
  // 'create' is idempotent when the alarm name already exists,
  // so calling this on every startup is safe.
  chrome.alarms.get("kittyguard-update", (existing) => {
    if (!existing) {
      chrome.alarms.create("kittyguard-update", {
        delayInMinutes: 1,                  // first run: 1 min after install
        periodInMinutes: UPDATE_INTERVAL_MINUTES
      });
      console.log("[KittyGuard] Update alarm scheduled");
    }
  });
}

// Listen for the alarm firing
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "kittyguard-update") {
    updateBlocklist();
  }
});

// Also export for direct call on first install
export { updateBlocklist };