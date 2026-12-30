/**
 * The scanner. It runs every rule over text, line by line, and returns the
 * findings — each one placed at a line and column, with the secret redacted and
 * its entropy measured. scanText works on any blob of code; scanDiff works on a
 * unified git diff and reports only ADDED lines, mapped back to their real line
 * numbers in the new file. That diff mode is what makes a useful pre-commit
 * hook: it only complains about what you're introducing, not what's already
 * there.
 */

import { shannonEntropy } from "./entropy.js";
import { redact } from "./redact.js";
import { RULES, type Rule, type Severity } from "./rules.js";

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  /** 1-based line number (in the file, for diffs). */
  line: number;
  /** 1-based column where the secret starts. */
  column: number;
  /** The raw secret. Kept for programmatic use; never print it to a human. */
  secret: string;
  /** A display-safe, masked version of the secret. */
  redacted: string;
  /** Entropy of the secret, in bits per character. */
  entropy: number;
  advice: string;
  /** Present for diff scans: the file the finding is in. */
  file?: string;
}

const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export { SEVERITY_RANK };
export type { Severity, Rule };

/** The worst severity across a set of findings, or null if there are none. */
export function worstSeverity(findings: Finding[]): Severity | null {
  let worst: Severity | null = null;
  for (const f of findings) {
    if (worst === null || SEVERITY_RANK[f.severity] > SEVERITY_RANK[worst]) worst = f.severity;
  }
  return worst;
}

function applyRule(rule: Rule, line: string, lineNo: number): Finding[] {
  const out: Finding[] = [];
  // Each rule's RegExp is global; reset lastIndex so repeated scans are clean.
  rule.pattern.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = rule.pattern.exec(line)) !== null) {
    const groupIndex = rule.group ?? 0;
    const secret = m[groupIndex];
    // Guard against a zero-width match looping forever.
    if (m[0] === "") {
      rule.pattern.lastIndex++;
      continue;
    }
    if (secret === undefined || secret === "") continue;
    const entropy = shannonEntropy(secret);
    if (rule.minEntropy !== undefined && entropy < rule.minEntropy) continue;
    const column = (groupIndex === 0 ? m.index : line.indexOf(secret, m.index)) + 1;
    out.push({
      ruleId: rule.id,
      title: rule.title,
      severity: rule.severity,
      line: lineNo,
      column,
      secret,
      redacted: redact(secret),
      entropy: Math.round(entropy * 100) / 100,
      advice: rule.advice,
    });
  }
  return out;
}

/** Scan a blob of text. Line numbers are 1-based. */
export function scanText(text: string): Finding[] {
  const findings: Finding[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    for (const rule of RULES) findings.push(...applyRule(rule, line, i + 1));
  }
  return dedupe(findings);
}

/**
 * Scan a unified git diff (e.g. the output of `git diff --cached`). Only added
 * lines are scanned, and findings carry the file they belong to and the line
 * number in the new version of that file.
 */
export function scanDiff(diff: string): Finding[] {
  const findings: Finding[] = [];
  let file: string | undefined;
  let newLineNo = 0;

  for (const raw of diff.split(/\r?\n/)) {
    if (raw.startsWith("+++ ")) {
      // "+++ b/path/to/file" — strip the "b/" prefix git adds.
      const path = raw.slice(4).replace(/^b\//, "").trim();
      file = path === "/dev/null" ? undefined : path;
      continue;
    }
    if (raw.startsWith("--- ")) continue;
    if (raw.startsWith("@@")) {
      // "@@ -oldStart,oldCount +newStart,newCount @@" — pick up the new start.
      const match = /\+(\d+)/.exec(raw);
      newLineNo = match ? parseInt(match[1]!, 10) : 0;
      continue;
    }
    if (raw.startsWith("+")) {
      const content = raw.slice(1);
      for (const rule of RULES) {
        for (const f of applyRule(rule, content, newLineNo)) findings.push({ ...f, file });
      }
      newLineNo++;
    } else if (raw.startsWith("-")) {
      // A removed line — doesn't exist in the new file, don't advance.
    } else {
      // Context line (usually prefixed with a space) — advances the new file.
      newLineNo++;
    }
  }
  return dedupe(findings);
}

/**
 * Collapse findings that point at the same secret in the same place. The generic
 * entropy rule often fires on a value a specific rule already named (an AWS key
 * is also "a hard-coded secret"); reporting both is just noise. We keep the most
 * severe, and on a tie the first — and rules are ordered specific-before-generic,
 * so the specific, better-worded finding wins.
 */
function dedupe(findings: Finding[]): Finding[] {
  const best = new Map<string, Finding>();
  const order: string[] = [];
  for (const f of findings) {
    const key = `${f.file ?? ""}:${f.line}:${f.column}:${f.secret}`;
    const existing = best.get(key);
    if (existing === undefined) {
      best.set(key, f);
      order.push(key);
    } else if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[existing.severity]) {
      best.set(key, f);
    }
  }
  return order.map((k) => best.get(k)!);
}
