# 🐱 KittyGuard

A free, open-source, local-first browser security extension that protects you from malicious websites — with cats.

> KittyGuard runs entirely on your device. No data ever leaves your browser. No accounts. No subscriptions. No cloud AI. Just a cat keeping watch.

---

## What it does

KittyGuard runs three layers of protection on every site you visit:

| Layer | What it checks | How |
|---|---|---|
| **Blocklist** | Known malicious domains | Checked against 4 free open-source threat feeds |
| **Heuristics** | Lookalike and typosquat domains | Local scoring engine — no API needed |
| **Content scan** | Phishing behaviour on the page | DOM scanner checks forms, text, and titles |

When something suspicious is found, a cat walks onto the screen and warns you. You get a 5-second pause before you can proceed — enough time to actually read the warning.

---

## Screenshots

> Add screenshots here once the extension is loaded in Chrome.

---

## Installation (developer mode)

1. Clone this repository:
   ```bash
   git clone https://github.com/yourusername/kittyguard.git
   cd kittyguard
   ```

2. Generate the icons (one-time setup):
   ```bash
   npm install
   node generate-icons.js
   ```

3. Open Chrome and go to `chrome://extensions`

4. Enable **Developer mode** (top-right toggle)

5. Click **Load unpacked** and select the `kittyguard/` folder

6. The extension loads immediately. Click the toolbar icon to open the popup.

---

## How the protection layers work

### Threat feed blocklist
KittyGuard downloads domain blocklists from four free community-maintained sources and stores them locally:

- [URLhaus](https://urlhaus.abuse.ch) — active malware URLs
- [PhishTank](https://www.phishtank.com) — verified phishing sites
- [OpenPhish](https://openphish.com) — community phishing feed
- [Feodo Tracker](https://feodotracker.abuse.ch) — botnet command and control domains

The list updates automatically every 6 hours in the background. You can also force an update from the popup.

### Heuristic analysis
Even if a domain isn't on any feed yet, KittyGuard can detect:

- **Lookalike domains** — `paypa1.com` is 1 edit away from `paypal.com`
- **Typosquatting** — classic substitutions like `1` for `l`, `0` for `o`
- **Homograph attacks** — Unicode characters that look identical to ASCII (Cyrillic `р` vs Latin `p`)
- **Suspicious patterns** — `secure-login-`, `-verify-account`, `-update-billing`
- **Brand embedding** — `paypal-secure-help.com` contains `paypal` but isn't PayPal
- **High entropy domains** — randomly generated names used by malware (DGA detection)

### DOM content scanning
After a page loads, KittyGuard scans the actual page content for:

- Login forms that submit to a different domain
- Page titles or headings claiming to be a brand the domain doesn't match
- Urgency language ("your account has been suspended", "verify immediately")
- Sensitive form fields (card numbers, SSN) on unrecognised domains

### Allowlist
If KittyGuard flags a site you know is safe, click **Trust this site** on the warning page. It's added to your personal allowlist and never checked again.

---

## Privacy

KittyGuard processes everything locally on your device.

- URLs are checked against a local database — never sent to a server
- No analytics, no telemetry, no crash reporting
- The only network requests KittyGuard makes are to download threat feed updates (plain text files from public URLs)
- Nothing about your browsing is ever stored beyond what's needed for the popup (recent block log, max 100 entries, stored locally in `chrome.storage`)

See [PRIVACY.md](PRIVACY.md) for the full policy.

---

## File structure

```
kittyguard/
  manifest.json       Chrome extension config (MV3)
  background.js       Service worker — URL interception, badge, stats
  content.js          DOM scanner injected into every page
  heuristics.js       Local scoring engine for suspicious domains
  updater.js          Threat feed fetcher with retry and fallback
  blocklist.json      Seed blocklist (replaced after first update)
  blocked.html        The kitty warning/block page
  popup.html          Toolbar popup — stats, breakdown, settings
  generate-icons.js   One-time script to generate icons/
  icons/              Extension icons at 16, 48, 128px
```

---

## Contributing

Contributions are very welcome. KittyGuard is a learning project — if you're new to browser extension development or cybersecurity, this is a good place to start.

**Good first contributions:**
- Adding more brands to the lists in `heuristics.js` and `content.js`
- Adding more urgency patterns to `content.js`
- Improving the cat SVG art in `blocked.html`
- Translating the UI to other languages
- Writing tests for the heuristics engine

**Before submitting a PR:**
1. Test with `chrome://extensions` developer mode
2. Check the service worker console for any `[KittyGuard]` errors
3. Verify no new false positives on common legitimate sites

---

## Roadmap

- [ ] Firefox support (WebExtensions API is compatible)
- [ ] Local ML model (ONNX.js phishing classifier — no API needed)
- [ ] Safe search integration
- [ ] Export/import allowlist
- [ ] Chrome Web Store release

---

## License

MIT — see [LICENSE](LICENSE)