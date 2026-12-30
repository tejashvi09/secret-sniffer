#!/usr/bin/env node
/**
 * Secret Sniffer on the command line.
 *
 *   secret-sniffer scan <files...>    scan one or more files
 *   secret-sniffer --staged           scan what git has staged (for pre-commit)
 *   git diff | secret-sniffer -       scan a diff piped in on stdin
 *   secret-sniffer --install-hook     install a pre-commit hook in this repo
 *
 * Options:
 *   --json          machine-readable output
 *   --min <sev>     exit 1 only if the worst finding is >= sev (default: low)
 *   -h, --help      show help
 *
 * Exit codes: 0 = nothing to block on, 1 = a secret at/above --min was found,
 * 2 = a usage or environment error. The non-zero exit is what lets it stand in
 * front of a commit or fail a CI job.
 *
 * Nothing is sent anywhere; files and diffs are scanned locally.
 */

import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, existsSync, chmodSync, mkdirSync } from "node:fs";
import { join } from "node:path";

import { scanText, scanDiff, worstSeverity, SEVERITY_RANK, type Finding, type Severity } from "./src/index.js";

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: string, s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = (s: string) => paint("1", s);
const dim = (s: string) => paint("2", s);
const SEVERITY_COLOR: Record<Severity, string> = { critical: "41;97", high: "31", medium: "33", low: "36", info: "2" };

interface Args {
  command?: "scan";
  files: string[];
  staged: boolean;
  fromStdin: boolean;
  installHook: boolean;
  json: boolean;
  min: Severity;
  help: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = { files: [], staged: false, fromStdin: false, installHook: false, json: false, min: "low", help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "scan") args.command = "scan";
    else if (a === "--staged") args.staged = true;
    else if (a === "--install-hook") args.installHook = true;
    else if (a === "--json") args.json = true;
    else if (a === "--min") args.min = argv[++i] as Severity;
    else if (a === "--help" || a === "-h") args.help = true;
    else if (a === "-") args.fromStdin = true;
    else if (!a.startsWith("-")) args.files.push(a);
  }
  return args;
}

const HELP = `secret-sniffer — find leaked secrets in code and git diffs

Usage:
  secret-sniffer scan <files...>   scan one or more files
  secret-sniffer --staged          scan staged changes (use as a pre-commit hook)
  git diff | secret-sniffer -      scan a unified diff from stdin
  secret-sniffer --install-hook    add a pre-commit hook to the current repo

Options:
  --json        output JSON instead of a report
  --min <sev>   exit 1 only if the worst finding is >= sev (info|low|medium|high|critical)
  -h, --help    show this help

Everything is scanned locally. Secrets are redacted in all output.`;

const HOOK = `#!/bin/sh
# Installed by secret-sniffer --install-hook.
# Blocks a commit if a secret is found in the staged changes.
secret-sniffer --staged || {
  echo
  echo "secret-sniffer blocked this commit. Remove or rotate the secret, or commit with --no-verify to override."
  exit 1
}
`;

function readStdin(): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf-8");
    process.stdin.on("data", (chunk: string) => (data += chunk));
    process.stdin.on("end", () => resolve(data));
  });
}

function git(args: string[]): string {
  return execFileSync("git", args, { encoding: "utf-8", maxBuffer: 64 * 1024 * 1024 });
}

function installHook(): number {
  let root: string;
  try {
    root = git(["rev-parse", "--git-dir"]).trim();
  } catch {
    console.error("Not a git repository — run this inside one.");
    return 2;
  }
  const hooksDir = join(root, "hooks");
  if (!existsSync(hooksDir)) mkdirSync(hooksDir, { recursive: true });
  const hookPath = join(hooksDir, "pre-commit");
  if (existsSync(hookPath)) {
    console.error(`A pre-commit hook already exists at ${hookPath}.`);
    console.error("Add this line to it instead:  secret-sniffer --staged || exit 1");
    return 2;
  }
  writeFileSync(hookPath, HOOK, "utf-8");
  try { chmodSync(hookPath, 0o755); } catch { /* Windows: ignore */ }
  console.log(`Installed pre-commit hook at ${hookPath}.`);
  console.log("Commits will now be scanned for secrets. Override one commit with git commit --no-verify.");
  return 0;
}

function isDiff(text: string): boolean {
  return /^diff --git /m.test(text) || /^@@ .* @@/m.test(text);
}

async function main(): Promise<number> {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) { console.log(HELP); return 0; }
  if (args.installHook) return installHook();

  let findings: Finding[] = [];

  if (args.staged) {
    let diff: string;
    try {
      diff = git(["diff", "--cached", "--no-color", "--unified=0"]);
    } catch {
      console.error("Couldn't read staged changes — is this a git repository?");
      return 2;
    }
    findings = scanDiff(diff);
  } else if (args.fromStdin) {
    const input = await readStdin();
    findings = isDiff(input) ? scanDiff(input) : scanText(input);
  } else if (args.command === "scan" && args.files.length > 0) {
    for (const file of args.files) {
      let text: string;
      try {
        text = readFileSync(file, "utf-8");
      } catch {
        console.error(`Could not read ${file}.`);
        return 2;
      }
      for (const f of scanText(text)) findings.push({ ...f, file });
    }
  } else {
    console.error("Nothing to scan. Give files, use --staged, or pipe a diff to -. See --help.");
    return 2;
  }

  const worst = worstSeverity(findings);

  if (args.json) {
    console.log(JSON.stringify({ ok: true, count: findings.length, worst, findings: findings.map(redactForJson) }, null, 2));
  } else {
    printReport(findings, worst);
  }

  if (worst !== null && SEVERITY_RANK[worst] >= SEVERITY_RANK[args.min]) return 1;
  return 0;
}

/** The JSON output never includes the raw secret — only the redacted form. */
function redactForJson(f: Finding): Omit<Finding, "secret"> {
  const { secret, ...rest } = f;
  return rest;
}

function printReport(findings: Finding[], worst: Severity | null): void {
  if (findings.length === 0) {
    console.log(paint("32", "✓ No secrets found."));
    return;
  }
  console.log(bold(`\n${findings.length} potential secret${findings.length === 1 ? "" : "s"} found:\n`));
  for (const f of findings) {
    const tag = paint(SEVERITY_COLOR[f.severity], ` ${f.severity.toUpperCase()} `);
    const where = f.file ? `${f.file}:${f.line}:${f.column}` : `line ${f.line}:${f.column}`;
    console.log(`  ${tag} ${bold(f.title)} ${dim(`(${where})`)}`);
    console.log(`      ${dim("value:")} ${f.redacted}   ${dim(`entropy ${f.entropy} bits/char`)}`);
    console.log(dim(`      ${f.advice}`));
    console.log();
  }
  console.log(dim(`Worst: ${worst}. Secrets are redacted above — rotate anything real, don't just delete the line.\n`));
}

main().then((code) => { process.exitCode = code; }, (err) => {
  console.error(err);
  process.exitCode = 1;
});
