import test from "node:test";
import assert from "node:assert/strict";

import { scanText, worstSeverity, redact } from "../src/index.js";

test("finds a known-shape AWS access key ID", () => {
  const findings = scanText('const id = "AKIAIOSFODNN7EXAMPLE";');
  const aws = findings.find((f) => f.ruleId === "aws-access-key-id");
  assert.ok(aws, "should flag the AWS access key ID");
  assert.equal(aws!.severity, "critical");
  assert.equal(aws!.line, 1);
});

test("finds a GitHub personal access token", () => {
  const token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
  const findings = scanText(`token=${token}`);
  assert.ok(findings.some((f) => f.ruleId === "github-pat"));
});

test("finds a private key block", () => {
  const findings = scanText("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----");
  assert.ok(findings.some((f) => f.ruleId === "private-key-block" && f.severity === "critical"));
});

test("flags a high-entropy hard-coded secret but not a low-entropy placeholder", () => {
  const hit = scanText('api_key = "A7f9Qz2Lp0Rx8Vn4Kd6"');
  assert.ok(hit.some((f) => f.ruleId === "generic-secret-assignment"), "real-looking secret is flagged");

  const miss = scanText('secret = "xxxxxxxxxxxxxxxx"');
  // Long enough to match the shape, but its entropy is far below the gate, so
  // an obvious placeholder doesn't become noise.
  assert.equal(miss.filter((f) => f.ruleId === "generic-secret-assignment").length, 0);
});

test("a value matched by a specific and the generic rule is reported once, specifically", () => {
  // A quoted GitHub PAT matches both github-pat (critical) and the generic
  // hard-coded-secret rule (high). Only the specific, more severe one should remain.
  const line = 'github_token = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"';
  const here = scanText(line).filter((f) => f.secret.startsWith("ghp_"));
  assert.equal(here.length, 1);
  assert.equal(here[0]!.ruleId, "github-pat");
  assert.equal(here[0]!.severity, "critical");
});

test("clean code produces no findings", () => {
  const findings = scanText("function add(a, b) {\n  return a + b;\n}\n");
  assert.deepEqual(findings, []);
});

test("the raw secret never appears in the redacted display form", () => {
  const findings = scanText('const id = "AKIAIOSFODNN7EXAMPLE";');
  const f = findings[0]!;
  assert.notEqual(f.redacted, f.secret);
  assert.ok(f.redacted.includes("•"), "middle should be masked");
  assert.ok(!f.redacted.includes("OSFODNN7EXAMP"), "the middle characters must not leak");
});

test("worstSeverity returns the single most severe level", () => {
  const hook = "https://hooks.slack.com/" + "services/T000/B000/xxxxxxxx";
  const findings = scanText('token = "ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"\nhook = "' + hook + '"');
  assert.equal(worstSeverity(findings), "critical");
  assert.equal(worstSeverity([]), null);
});

test("redact keeps the ends and masks the middle", () => {
  const expected = "AKIA" + "•".repeat(10) + "MPLE";
  assert.equal(redact("AKIAIOSFODNN7EXAMPLE"), expected);
});
