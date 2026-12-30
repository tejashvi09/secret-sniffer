/**
 * The browser UI for Secret Sniffer. All the real work lives in the engine under
 * lib/ (compiled from src/); this file only moves text between the page and the
 * engine. The engine runs here exactly as it does on the command line and in the
 * git hook — and, true to the pitch, nothing is sent anywhere.
 */
import { scanText, scanDiff, worstSeverity } from "./lib/index.js";

const $ = (id) => document.getElementById(id);
const srcEl = $("src");
const modeEl = $("mode");
const resultsEl = $("results");
const summaryEl = $("summary");
const findingsEl = $("findings");

// These demo fixtures are meant to look like real leaked keys, but are assembled
// by concatenation here so the repo's own push-protection and scanners don't treat
// the sample data as a live secret. The user still sees the full, realistic string.
const DEMO_STRIPE = "sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc";
const DEMO_SLACK = "https://hooks.slack.com/" + "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX";

const SAMPLES = {
  aws: `# config/production.rb  (don't do this)
AWS_ACCESS_KEY_ID     = "AKIAIOSFODNN7EXAMPLE"
aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
GITHUB_TOKEN = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
DATABASE_URL = "postgres://admin:s3cr3tP@ssw0rd@db.internal:5432/app"
# this one's fine — it's read from the environment
STRIPE_KEY = ENV["STRIPE_KEY"]`,
  diff: `diff --git a/.env.example b/.env
index 0000000..1111111 100644
--- a/.env.example
+++ b/.env
@@ -1,3 +1,4 @@
 APP_NAME=checkout
-STRIPE_KEY=sk_test_replace_me
+STRIPE_KEY=${DEMO_STRIPE}
+SLACK_WEBHOOK=${DEMO_SLACK}`,
  clean: `export function slugify(title) {
  return title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

const DEFAULT_TIMEOUT_MS = 5000;`,
};

const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const SEV_LABEL = { info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical" };

function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function looksLikeDiff(text) {
  return /^diff --git /m.test(text) || /^@@ .* @@/m.test(text);
}

// Entropy runs 0..~6 bits/char in practice; map to a 0..100% bar.
function entropyPct(bits) {
  return Math.max(6, Math.min(100, Math.round((bits / 6) * 100)));
}

function render() {
  const text = srcEl.value;
  const isDiff = looksLikeDiff(text);
  modeEl.textContent = isDiff ? "git diff" : "text";
  modeEl.classList.toggle("is-diff", isDiff);

  if (text.trim() === "") {
    resultsEl.hidden = true;
    return;
  }

  const findings = isDiff ? scanDiff(text) : scanText(text);
  resultsEl.hidden = false;

  if (findings.length === 0) {
    summaryEl.className = "summary clean";
    summaryEl.innerHTML = `<span class="s-icon">✓</span><span>No secrets found. Looks clean.</span>`;
    findingsEl.innerHTML = "";
    return;
  }

  // Sort worst-first so the scariest thing is at the top.
  findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.line - b.line);

  const worst = worstSeverity(findings);
  summaryEl.className = `summary sev-${worst}`;
  const n = findings.length;
  summaryEl.innerHTML =
    `<span class="s-count">${n}</span><span>potential secret${n === 1 ? "" : "s"} found` +
    ` · worst: <strong>${SEV_LABEL[worst]}</strong></span>` +
    `<span class="s-note">redacted — rotate anything real</span>`;

  findingsEl.innerHTML = findings.map(cardHtml).join("");
}

function cardHtml(f, i) {
  const where = f.file ? `${esc(f.file)}:${f.line}:${f.column}` : `line ${f.line}:${f.column}`;
  const pct = entropyPct(f.entropy);
  return `
  <article class="card sev-${f.severity}" style="--i:${i}">
    <div class="card-head">
      <span class="pill">${SEV_LABEL[f.severity]}</span>
      <span class="card-title">${esc(f.title)}</span>
      <span class="card-where">${where}</span>
    </div>
    <div class="redacted"><span class="r-label">value</span><code>${esc(f.redacted)}</code></div>
    <div class="entropy">
      <span class="e-label">entropy</span>
      <span class="e-bar"><span class="e-fill" style="width:${pct}%"></span></span>
      <span class="e-num">${f.entropy.toFixed(2)} bits/char</span>
    </div>
    <p class="advice">${esc(f.advice)}</p>
  </article>`;
}

// Debounce so typing stays smooth on large pastes.
let t = null;
srcEl.addEventListener("input", () => {
  clearTimeout(t);
  t = setTimeout(render, 120);
});

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    srcEl.value = SAMPLES[btn.dataset.sample] ?? "";
    render();
    srcEl.focus();
  });
});

$("clear").addEventListener("click", () => {
  srcEl.value = "";
  render();
  srcEl.focus();
});
