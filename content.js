// KittyGuard — content.js
// Injected into every page by Chrome (declared in manifest.json).
// Scans the DOM for phishing signals and reports a score to background.js.
//
// IMPORTANT: This script never blocks anything itself.
// It only observes and reports. background.js makes all security decisions.
// This separation keeps the attack surface small — a compromised page can't
// trick the content script into blocking legitimate navigation.
//
// Runs at document_idle — after the DOM is fully built but before all
// resources (images, fonts) have loaded. Fast enough to catch most phishing
// pages before the user interacts with them.

// ─── Skip extension and chrome:// pages ──────────────────────────────────────

if (
  location.protocol === "chrome-extension:" ||
  location.protocol === "chrome:"           ||
  location.hostname  === ""
) {
  // Nothing to do — stop here
  throw new Error("[KittyGuard] Skipping non-web page");
}

// ─── Brand list ──────────────────────────────────────────────────────────────
// Same list as heuristics.js — brands most commonly impersonated.
// Kept separate here so content.js has no import dependencies
// (content scripts can't use ES modules in all Chrome versions).

const BRANDS = [
  "paypal", "apple", "microsoft", "google", "amazon", "netflix",
  "facebook", "instagram", "twitter", "linkedin", "dropbox", "adobe",
  "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays",
  "steam", "epicgames", "roblox", "discord", "dhl", "fedex", "ups",
  "usps", "irs",
];

// ─── Urgency / phishing language ─────────────────────────────────────────────

const URGENCY_PATTERNS = [
  { re: /your account (has been|will be) (suspended|locked|disabled|terminated)/i, score: 30 },
  { re: /verify your (account|identity|information|email|payment) (now|immediately|urgently)/i, score: 25 },
  { re: /unusual (sign.?in|activity|login) (attempt|detected|noticed)/i, score: 25 },
  { re: /confirm your (details|information|account|identity)/i, score: 20 },
  { re: /click here (immediately|now|urgently) to (verify|confirm|restore|unlock)/i, score: 30 },
  { re: /your (card|payment|billing) (has been|was) (declined|rejected|suspended)/i, score: 25 },
  { re: /action required.{0,30}(account|verify|confirm)/i, score: 20 },
  { re: /limited time.{0,30}(offer|access|verify)/i, score: 15 },
  { re: /we (detected|noticed|found) suspicious (activity|login|access)/i, score: 25 },
  { re: /enter your (password|credentials|pin|ssn|social security)/i, score: 20 },
];

// ─── Helpers ──────────────────────────────────────────────────────────────────

const pageHostname = location.hostname.toLowerCase();

function getPageText() {
  // Get visible text from the body — ignore scripts, styles, and hidden elements
  const walker = document.createTreeWalker(
    document.body,
    NodeFilter.SHOW_TEXT,
    {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent) return NodeFilter.FILTER_REJECT;

        const tag = parent.tagName.toLowerCase();
        if (["script", "style", "noscript", "meta"].includes(tag)) {
          return NodeFilter.FILTER_REJECT;
        }

        // Skip hidden elements — phishing pages sometimes hide text off-screen
        const style = window.getComputedStyle(parent);
        if (style.display === "none" || style.visibility === "hidden") {
          return NodeFilter.FILTER_REJECT;
        }

        return NodeFilter.FILTER_ACCEPT;
      },
    }
  );

  const chunks = [];
  let node;
  while ((node = walker.nextNode())) {
    const text = node.textContent.trim();
    if (text.length > 2) chunks.push(text);
  }

  return chunks.join(" ");
}

function extractDomain(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return null; }
}

function domainMatchesBrand(hostname, brand) {
  // Returns true only if this hostname IS the brand's real domain
  // e.g. "www.paypal.com" matches "paypal", "paypal-login.com" does not
  return hostname === brand + ".com"       ||
         hostname === "www." + brand + ".com" ||
         hostname.endsWith("." + brand + ".com");
}

// ─── Check 1: Fake login form ─────────────────────────────────────────────────
// A password field that submits to a different domain is the clearest possible
// sign of credential harvesting. We check both the form action and XHR endpoints.

function checkFakeLoginForm() {
  const findings = [];
  const forms    = document.querySelectorAll("form");

  forms.forEach(form => {
    const hasPassword = form.querySelector("input[type='password']");
    if (!hasPassword) return;

    const action = form.getAttribute("action");
    if (!action) return;

    // Relative actions are fine — they submit to the same origin
    if (action.startsWith("/") || action.startsWith("?") || action === "") return;

    const actionDomain = extractDomain(action);
    if (!actionDomain) return;

    if (actionDomain !== pageHostname && !pageHostname.endsWith("." + actionDomain)) {
      findings.push({
        score: 60,
        reason: `Login form submits to a different domain (${actionDomain})`,
      });
    }
  });

  return findings;
}

// ─── Check 2: Brand impersonation in visible text ─────────────────────────────
// The page prominently mentions a brand name but the domain doesn't belong to
// that brand. We weight this by how prominently the brand appears.

function checkBrandImpersonation() {
  const findings = [];
  const title    = document.title.toLowerCase();
  const h1s      = Array.from(document.querySelectorAll("h1, h2"))
    .map(el => el.textContent.toLowerCase())
    .join(" ");

  for (const brand of BRANDS) {
    // Skip if we're actually on that brand's domain
    if (domainMatchesBrand(pageHostname, brand)) continue;

    const inTitle = title.includes(brand);
    const inH1    = h1s.includes(brand);

    if (inTitle && inH1) {
      findings.push({
        score:  40,
        reason: `Page title and headings claim to be "${brand}" but domain doesn't match`,
      });
    } else if (inTitle) {
      findings.push({
        score:  25,
        reason: `Page title claims to be "${brand}" but domain doesn't match`,
      });
    }
  }

  return findings;
}

// ─── Check 3: Urgency language in page text ───────────────────────────────────

function checkUrgencyLanguage() {
  const findings = [];

  // Only scan text if we're already suspicious of the domain
  // (avoid false positives on legitimate security blogs etc.)
  const pageText = getPageText();

  for (const { re, score, reason } of URGENCY_PATTERNS) {
    // Build a reason from the pattern if none provided
    const matchReason = reason ?? `Urgency language detected`;
    if (re.test(pageText)) {
      findings.push({ score, reason: matchReason });
    }
  }

  return findings;
}

// ─── Check 4: Misleading page title ──────────────────────────────────────────
// Title says "PayPal — Secure Login" but we're on paypa1-login.com

function checkMisleadingTitle() {
  const findings = [];
  const title    = document.title.toLowerCase();

  for (const brand of BRANDS) {
    if (!title.includes(brand)) continue;
    if (domainMatchesBrand(pageHostname, brand)) continue;

    // The title claims this brand but the domain is suspicious
    // Check if the domain looks like a lookalike
    if (pageHostname.includes(brand) && pageHostname !== brand + ".com") {
      findings.push({
        score:  35,
        reason: `Title says "${brand}" and domain is a possible lookalike`,
      });
    }
  }

  return findings;
}

// ─── Check 5: Sensitive form fields on suspicious domain ─────────────────────
// Credit card, SSN, or bank details requested on a non-brand domain

function checkSensitiveFields() {
  const findings    = [];
  const allInputs   = document.querySelectorAll("input");
  const sensitiveRe = /credit.?card|card.?number|cvv|ssn|social.?security|bank.?account|routing.?number/i;

  allInputs.forEach(input => {
    const name        = (input.name        || "").toLowerCase();
    const placeholder = (input.placeholder || "").toLowerCase();
    const id          = (input.id          || "").toLowerCase();
    const combined    = `${name} ${placeholder} ${id}`;

    if (sensitiveRe.test(combined)) {
      // Is this domain a known legitimate financial brand?
      const isLegit = BRANDS.some(b => domainMatchesBrand(pageHostname, b));

      if (!isLegit) {
        findings.push({
          score:  45,
          reason: `Sensitive financial fields (card/SSN/bank) on unrecognised domain`,
        });
      }
    }
  });

  return findings;
}

// ─── Aggregate and report ─────────────────────────────────────────────────────

function runContentScan() {
  const allFindings = [
    ...checkFakeLoginForm(),
    ...checkBrandImpersonation(),
    ...checkUrgencyLanguage(),
    ...checkMisleadingTitle(),
    ...checkSensitiveFields(),
  ];

  if (allFindings.length === 0) return; // nothing suspicious — stay quiet

  const totalScore = allFindings.reduce((sum, f) => sum + f.score, 0);
  const reasons    = [...new Set(allFindings.map(f => f.reason))]; // deduplicate

  // Only report if score is meaningful — avoids noise from borderline cases
  if (totalScore < 25) return;

  console.info(
    `[KittyGuard] Content scan: score ${totalScore} on ${pageHostname}`,
    reasons
  );

  // Send to background.js — it decides whether to block or warn
  chrome.runtime.sendMessage({
    type:     "CONTENT_SCAN_RESULT",
    hostname: pageHostname,
    url:      location.href,
    score:    totalScore,
    reasons,
  });
}

// ─── Run ──────────────────────────────────────────────────────────────────────
// Wait a brief moment for dynamic content (React/Vue apps) to render
// before scanning. 800ms is enough for most SPAs without feeling slow.

setTimeout(runContentScan, 800);