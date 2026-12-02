# KittyGuard Privacy Policy

**Last updated:** 2024

KittyGuard is a local-first browser extension. This policy explains exactly what data is processed, where it goes, and what is stored.

---

## What KittyGuard processes

When you visit a website, KittyGuard processes the URL and hostname of that page to check whether it appears malicious. This check happens entirely on your device using locally stored data.

When content scanning is enabled (the default), KittyGuard also reads the visible text, page title, and form structure of pages you visit to detect phishing behaviour. This analysis happens entirely in your browser — the page content is never sent anywhere.

---

## What KittyGuard does NOT do

- KittyGuard **never** sends your browsing history, URLs, or page content to any server
- KittyGuard **never** collects personal information
- KittyGuard **never** uses analytics or telemetry
- KittyGuard **never** sells or shares any data
- KittyGuard **never** requires an account or login

---

## What is stored locally

KittyGuard stores the following data in your browser's local storage (`chrome.storage.local`), which never leaves your device:

| Data | Purpose | Retention |
|---|---|---|
| Blocklist (domain list) | Checking visited URLs | Until next update or uninstall |
| Block log (last 100 entries) | Showing recent activity in popup | Until cleared by user or uninstall |
| Allowlist (trusted domains) | Skipping checks on trusted sites | Until removed by user or uninstall |
| Feed health status | Showing update status in popup | Until next update or uninstall |
| Settings (toggles) | Remembering your preferences | Until changed or uninstall |

---

## Network requests

KittyGuard makes the following outbound network requests:

- **Threat feed updates** — KittyGuard periodically downloads plain-text domain blocklists from these public URLs:
  - `https://urlhaus.abuse.ch/downloads/text/`
  - `https://data.phishtank.com/data/online-valid.csv`
  - `https://openphish.com/feed.txt`
  - `https://feodotracker.abuse.ch/downloads/domainblocklist.txt`

These are anonymous downloads of public files. No information about you or your browsing is included in these requests. These requests may fail due to browser security restrictions (CORS) — if they do, KittyGuard continues using its existing local data.

No other network requests are made.

---

## Permissions explained

KittyGuard requests the following Chrome permissions:

| Permission | Why it's needed |
|---|---|
| `webNavigation` | To intercept page navigations and check URLs before they load |
| `storage` | To store the blocklist, settings, and activity log locally |
| `tabs` | To redirect flagged tabs to the warning page |
| `alarms` | To schedule automatic blocklist updates every 6 hours |
| `host_permissions: <all_urls>` | To check URLs on any website you visit |

---

## Open source

KittyGuard is fully open source. You can read every line of code at:
`https://github.com/yourusername/kittyguard`

There are no hidden features, obfuscated code, or server-side components.

---

## Contact

If you have questions about this privacy policy, open an issue on GitHub.