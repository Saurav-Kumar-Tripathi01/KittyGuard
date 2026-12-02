// KittyGuard — generate-icons.js
// Draws the KittyGuard cat face at 16, 48, and 128px and saves PNG files.
//
// Run once from the kittyguard/ directory:
//   npm install canvas
//   node generate-icons.js
//
// Requires Node.js. The canvas package uses native bindings (C++) so npm
// will compile it on first install — takes ~30 seconds, normal.

const { createCanvas } = require("canvas");
const fs               = require("fs");
const path             = require("path");

const SIZES = [16, 48, 128];

// Make the icons/ directory if it doesn't exist
const iconsDir = path.join(__dirname, "icons");
if (!fs.existsSync(iconsDir)) fs.mkdirSync(iconsDir);

// ─── Drawing function ─────────────────────────────────────────────────────────
// Everything is drawn proportionally — multiply by (size / 128) to scale.
// The reference design is at 128px.

function drawIcon(size) {
  const canvas = createCanvas(size, size);
  const ctx    = canvas.getContext("2d");
  const s      = size / 128; // scale factor

  // ── Background circle ──
  ctx.fillStyle = "#0f0f13";
  ctx.beginPath();
  ctx.arc(size / 2, size / 2, size / 2, 0, Math.PI * 2);
  ctx.fill();

  // Skip fine details below 32px — they become noise
  const detailed = size >= 32;

  // ── Ears ──
  ctx.fillStyle = "#1a1a22";
  ctx.strokeStyle = "#ff6b6b";
  ctx.lineWidth = 2 * s;

  // Left ear
  ctx.beginPath();
  ctx.moveTo(32 * s, 52 * s);
  ctx.lineTo(20 * s, 20 * s);
  ctx.lineTo(54 * s, 42 * s);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  // Right ear
  ctx.beginPath();
  ctx.moveTo(96 * s, 52 * s);
  ctx.lineTo(108 * s, 20 * s);
  ctx.lineTo(74 * s, 42 * s);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  // Inner ear tint (left)
  if (detailed) {
    ctx.fillStyle = "rgba(255, 107, 107, 0.3)";
    ctx.beginPath();
    ctx.moveTo(35 * s, 50 * s);
    ctx.lineTo(26 * s, 28 * s);
    ctx.lineTo(50 * s, 44 * s);
    ctx.closePath();
    ctx.fill();

    // Inner ear tint (right)
    ctx.beginPath();
    ctx.moveTo(93 * s, 50 * s);
    ctx.lineTo(102 * s, 28 * s);
    ctx.lineTo(78 * s, 44 * s);
    ctx.closePath();
    ctx.fill();
  }

  // ── Head ──
  ctx.fillStyle = "#1a1a22";
  ctx.strokeStyle = "#ff6b6b";
  ctx.lineWidth = 2.5 * s;
  ctx.beginPath();
  ctx.arc(64 * s, 68 * s, 36 * s, 0, Math.PI * 2);
  ctx.fill();
  ctx.stroke();

  // ── Eyes ──
  ctx.fillStyle = "rgba(255, 107, 107, 0.9)";

  // Left eye
  ctx.beginPath();
  ctx.ellipse(50 * s, 65 * s, 7 * s, 8 * s, 0, 0, Math.PI * 2);
  ctx.fill();

  // Right eye
  ctx.beginPath();
  ctx.ellipse(78 * s, 65 * s, 7 * s, 8 * s, 0, 0, Math.PI * 2);
  ctx.fill();

  // Pupils
  if (detailed) {
    ctx.fillStyle = "#0f0f13";
    ctx.beginPath();
    ctx.ellipse(50 * s, 66 * s, 3 * s, 6 * s, 0, 0, Math.PI * 2);
    ctx.fill();
    ctx.beginPath();
    ctx.ellipse(78 * s, 66 * s, 3 * s, 6 * s, 0, 0, Math.PI * 2);
    ctx.fill();
  }

  // ── Nose ──
  if (detailed) {
    ctx.fillStyle = "rgba(255, 107, 107, 0.7)";
    ctx.beginPath();
    ctx.moveTo(64 * s, 76 * s);
    ctx.lineTo(60 * s, 81 * s);
    ctx.lineTo(68 * s, 81 * s);
    ctx.closePath();
    ctx.fill();

    // ── Whiskers ──
    ctx.strokeStyle = "rgba(255, 107, 107, 0.4)";
    ctx.lineWidth = 1 * s;

    // Left whiskers
    ctx.beginPath(); ctx.moveTo(28 * s, 74 * s); ctx.lineTo(54 * s, 77 * s); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(28 * s, 79 * s); ctx.lineTo(54 * s, 79 * s); ctx.stroke();

    // Right whiskers
    ctx.beginPath(); ctx.moveTo(100 * s, 74 * s); ctx.lineTo(74 * s, 77 * s); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(100 * s, 79 * s); ctx.lineTo(74 * s, 79 * s); ctx.stroke();
  }

  return canvas;
}

// ─── Generate all sizes ───────────────────────────────────────────────────────

SIZES.forEach(size => {
  const canvas   = drawIcon(size);
  const filename = path.join(iconsDir, `icon${size}.png`);
  const buffer   = canvas.toBuffer("image/png");

  fs.writeFileSync(filename, buffer);
  console.log(`✓ icons/icon${size}.png (${buffer.length} bytes)`);
});

console.log("\nAll icons generated. Reload the extension on chrome://extensions.");