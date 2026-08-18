// KittyGuard — heuristics.js
// Detects suspicious domains using pure logic — no API, no external calls.
// Each check contributes a score. If total score >= BLOCK_THRESHOLD, block it.
// If score >= WARN_THRESHOLD, warn but allow.
//
// Scoring philosophy: one suspicious signal might be a coincidence.
// Three signals together is almost certainly malicious.

// ─── Thresholds ──────────────────────────────────────────────────────────────

export const SCORES = {
  BLOCK: 70,   // block the site outright
  WARN:  40,   // show a softer warning but allow through
};

// ─── Brand list ──────────────────────────────────────────────────────────────
// These are the domains most commonly impersonated in phishing attacks.
// We only store the core domain name, not the TLD, because attackers
// use any TLD they can register: paypal.net, paypal.xyz, paypal-login.com etc.

const BRANDS = [
  "paypal", "apple", "microsoft", "google", "amazon", "netflix",
  "facebook", "instagram", "twitter", "linkedin", "dropbox", "adobe",
  "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays",
  "steam", "epicgames", "roblox", "discord",
  "dhl", "fedex", "ups", "usps",
  "irs", "gov", "nhs",
];

// ─── Homograph map ───────────────────────────────────────────────────────────
// Unicode characters that are visually identical (or near-identical) to ASCII.
// Attackers register domains using these to fool the human eye.
// e.g. "раypal.com" — the р is Cyrillic U+0440, not Latin p.

const HOMOGRAPH_MAP = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", // Cyrillic
  "ο": "o", "ρ": "p", "ν": "v", "υ": "u", "α": "a", "ε": "e", // Greek
  "і": "i", "ј": "j",                                            // misc lookalikes
  "ℐ": "I", "ℓ": "l", "℮": "e",                                 // letterlike
  "１": "1", "２": "2", "３": "3",                               // fullwidth digits
};

// ─── Suspicious keyword patterns ─────────────────────────────────────────────
// These substrings in a domain name are strong signals of phishing intent.
// Weighted by severity.

const SUSPICIOUS_PATTERNS = [
  { pattern: /secure[-_]?login/i,       score: 25, reason: "Fake secure login" },
  { pattern: /login[-_]?secure/i,       score: 25, reason: "Fake secure login" },
  { pattern: /account[-_]?verify/i,     score: 25, reason: "Account verification scam" },
  { pattern: /verify[-_]?account/i,     score: 25, reason: "Account verification scam" },
  { pattern: /password[-_]?reset/i,     score: 20, reason: "Password reset phish" },
  { pattern: /confirm[-_]?identity/i,   score: 25, reason: "Identity confirmation scam" },
  { pattern: /support[-_]?help/i,       score: 15, reason: "Fake support page" },
  { pattern: /update[-_]?billing/i,     score: 25, reason: "Billing update scam" },
  { pattern: /suspended[-_]?account/i,  score: 30, reason: "Account suspension scam" },
  { pattern: /unusual[-_]?activity/i,   score: 20, reason: "Security alert scam" },
  { pattern: /free[-_]?gift/i,          score: 20, reason: "Gift scam" },
  { pattern: /claim[-_]?prize/i,        score: 30, reason: "Prize scam" },
  { pattern: /[\d]{6,}/,                score: 15, reason: "Many digits in domain" },
];

// ─── Levenshtein distance ─────────────────────────────────────────────────────
// Counts the minimum number of single-character edits (insert, delete, replace)
// to turn one string into another.
// e.g. levenshtein("paypal", "paypa1") = 1  (one substitution: l → 1)
//      levenshtein("google", "g00gle") = 2  (two substitutions: o → 0)

function levenshtein(a, b) {
  // Build a 2D matrix of edit distances.
  // matrix[i][j] = distance between a[0..i] and b[0..j]
  const matrix = Array.from({ length: b.length + 1 }, (_, i) =>
    Array.from({ length: a.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );

  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      if (b[i - 1] === a[j - 1]) {
        matrix[i][j] = matrix[i - 1][j - 1]; // characters match — no edit needed
      } else {
        matrix[i][j] = 1 + Math.min(
          matrix[i - 1][j],     // deletion
          matrix[i][j - 1],     // insertion
          matrix[i - 1][j - 1]  // substitution
        );
      }
    }
  }

  return matrix[b.length][a.length];
}

// ─── Entropy calculation ──────────────────────────────────────────────────────
// Shannon entropy measures how random a string looks.
// "google" = low entropy (repeated letters, familiar pattern)
// "xk3f9zqm" = high entropy (looks like it was randomly generated)
// DGA (domain generation algorithm) malware produces high-entropy domains
// like "a7f3k9zx.com" that act as command & control servers.

function shannonEntropy(str) {
  const freq = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// ─── Homograph normalisation ──────────────────────────────────────────────────
// Replaces lookalike Unicode chars with their ASCII equivalents.
// Used both for detection and for making the normalised form visible to the user.

function normaliseHomographs(hostname) {
  let result = "";
  for (const ch of hostname) {
    result += HOMOGRAPH_MAP[ch] ?? ch;
  }
  return result;
}

function containsHomographs(hostname) {
  return hostname !== normaliseHomographs(hostname);
}

// ─── Extract the registrable domain ──────────────────────────────────────────
// Strips subdomains to get the core domain we compare against brands.
// "secure.login.paypal-verify.com" → "paypal-verify"
// We strip the TLD and everything after the last dot before it.

function extractCoreDomain(hostname) {
  // Remove known multi-part TLDs first (.co.uk, .com.au etc.)
  const withoutTld = hostname
    .replace(/\.(co\.[a-z]{2}|com\.[a-z]{2}|org\.[a-z]{2}|net\.[a-z]{2})$/, "")
    .replace(/\.[a-z]{2,}$/, "");

  // Take the last segment (rightmost subdomain before TLD)
  const parts = withoutTld.split(".");
  return parts[parts.length - 1].toLowerCase();
}

// ─── Check 1: Lookalike brand detection ──────────────────────────────────────

function checkLookalike(hostname) {
  const core = extractCoreDomain(hostname);
  const findings = [];

  for (const brand of BRANDS) {
    // Skip if the domain IS the brand (exact match = legitimate)
    if (core === brand) continue;

    // Skip very short domains — edit distance is meaningless on 2-char strings
    if (core.length < 4 || brand.length < 4) continue;

    const dist = levenshtein(core, brand);

    // Distance 1: one character off — very suspicious
    // Distance 2: two characters off — suspicious if the strings are similar length
    if (dist === 1) {
      findings.push({ score: 40, reason: `1 edit from "${brand}" (lookalike)` });
    } else if (dist === 2 && core.length >= brand.length - 1) {
      findings.push({ score: 20, reason: `2 edits from "${brand}" (possible lookalike)` });
    }
  }

  // Return the highest-scoring finding only (avoid stacking for same type)
  return findings.sort((a, b) => b.score - a.score)[0] ?? null;
}

// ─── Check 2: Brand name embedded in domain ───────────────────────────────────
// "paypal-secure-login.com" contains "paypal" but isn't paypal.com.
// Legitimate companies don't put their own name in a subdomain like this.

function checkBrandEmbedding(hostname) {
  const full = hostname.toLowerCase();
  const core = extractCoreDomain(hostname);

  for (const brand of BRANDS) {
    // The core domain contains a brand name but isn't the brand's real domain
    if (core.includes(brand) && core !== brand) {
      return { score: 35, reason: `"${brand}" embedded in domain (not official)` };
    }

    // Brand appears as a subdomain prefix: "paypal.evil.com"
    if (full.startsWith(brand + ".") && !full.endsWith("." + brand + ".com")) {
      return { score: 30, reason: `"${brand}" used as subdomain prefix` };
    }
  }

  return null;
}

// ─── Check 3: Typosquatting patterns ─────────────────────────────────────────
// Classic character substitutions attackers use:
//   l → 1  (el to one)
//   o → 0  (oh to zero)
//   rn → m (looks identical in some fonts)
//   i → l  (eye to el)

function checkTyposquatting(hostname) {
  const core = extractCoreDomain(hostname);

  const substitutions = [
    { from: "1", to: "l" },
    { from: "0", to: "o" },
    { from: "rn", to: "m" },
    { from: "vv", to: "w" },
    { from: "cl", to: "d" },
  ];

  for (const { from, to } of substitutions) {
    if (core.includes(from)) {
      // Try reversing the substitution and check if it matches a brand
      const normalised = core.replaceAll(from, to);
      for (const brand of BRANDS) {
        if (normalised === brand) {
          return {
            score: 45,
            reason: `Typosquat: "${core}" looks like "${brand}" (${from}→${to})`
          };
        }
      }
    }
  }

  return null;
}

// ─── Check 4: Homograph attack ────────────────────────────────────────────────

function checkHomograph(hostname) {
  if (!containsHomographs(hostname)) return null;

  const normalised = normaliseHomographs(hostname);
  const normCore = extractCoreDomain(normalised);

  for (const brand of BRANDS) {
    if (normCore === brand || normCore.includes(brand)) {
      return {
        score: 60,
        reason: `Homograph attack: Unicode chars mimicking "${brand}"`
      };
    }
  }

  // Even without a brand match, Unicode in a domain is suspicious
  return { score: 20, reason: "Non-ASCII Unicode characters in domain" };
}

// ─── Check 5: Suspicious keyword patterns ────────────────────────────────────

function checkPatterns(hostname) {
  const full = hostname.toLowerCase();
  const findings = [];

  for (const { pattern, score, reason } of SUSPICIOUS_PATTERNS) {
    if (pattern.test(full)) {
      findings.push({ score, reason });
    }
  }

  // Return highest scoring pattern match
  return findings.sort((a, b) => b.score - a.score)[0] ?? null;
}

// ─── Check 6: Entropy (DGA detection) ────────────────────────────────────────

function checkEntropy(hostname) {
  const core = extractCoreDomain(hostname);

  // Only meaningful on longer domains — short domains are naturally high entropy
  if (core.length < 8) return null;

  const entropy = shannonEntropy(core);

  // Entropy > 3.8 on a domain of 8+ chars is a strong DGA signal.
  // Real brand names: google=2.25, facebook=2.75, microsoft=3.17
  // DGA examples: xk3f9zqm=3.0, a7f3k9zxp=3.25, qlwzmxkvr=3.32
  if (entropy > 3.8) {
    return { score: 30, reason: `High entropy domain (possible DGA malware host)` };
  }

  if (entropy > 3.5) {
    return { score: 15, reason: `Elevated entropy domain` };
  }

  return null;
}

// ─── Master check ─────────────────────────────────────────────────────────────
// Runs all checks, aggregates scores, returns a verdict object.

export function analyseHostname(hostname) {
  if (!hostname) return { score: 0, verdict: "allow", reasons: [] };

  // Skip local/private addresses — never flag these
  if (
    hostname === "localhost" ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) // IPv4
  ) {
    return { score: 0, verdict: "allow", reasons: [] };
  }

  const checks = [
    checkLookalike(hostname),
    checkBrandEmbedding(hostname),
    checkTyposquatting(hostname),
    checkHomograph(hostname),
    checkPatterns(hostname),
    checkEntropy(hostname),
  ];

  const findings = checks.filter(Boolean);
  const totalScore = findings.reduce((sum, f) => sum + f.score, 0);
  const reasons = findings.map(f => f.reason);

  let verdict = "allow";
  if (totalScore >= SCORES.BLOCK) verdict = "block";
  else if (totalScore >= SCORES.WARN)  verdict = "warn";

  return { score: totalScore, verdict, reasons };
}