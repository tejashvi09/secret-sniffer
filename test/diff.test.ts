import test from "node:test";
import assert from "node:assert/strict";

import { scanDiff } from "../src/index.js";

// A unified diff that adds a file with a secret partway down, and also removes a
// line that happens to contain a key. Only the added one should be reported.
const DIFF = `diff --git a/config.js b/config.js
index e69de29..1234567 100644
--- a/config.js
+++ b/config.js
@@ -1,2 +1,5 @@
 const region = "us-east-1";
-const old = "AKIAOLDOLDOLDOLDOLD0";
+const name = "service";
+const key = "AKIAIOSFODNN7EXAMPLE";
+module.exports = { name, key };
`;

test("scanDiff reports a secret added in a diff", () => {
  const findings = scanDiff(DIFF);
  const aws = findings.find((f) => f.ruleId === "aws-access-key-id");
  assert.ok(aws, "the added AWS key should be found");
});

test("scanDiff maps the finding to the right file and new-file line number", () => {
  const aws = scanDiff(DIFF).find((f) => f.ruleId === "aws-access-key-id")!;
  assert.equal(aws.file, "config.js");
  // Hunk starts at new line 1: context(1) name(2) key(3).
  assert.equal(aws.line, 3);
});

test("scanDiff ignores removed lines", () => {
  // The removed line's key (AKIAOLDOLDOLDOLDOLD0) must not be reported.
  const findings = scanDiff(DIFF);
  assert.ok(!findings.some((f) => f.secret === "AKIAOLDOLDOLDOLDOLD0"));
});

test("scanDiff handles a new file added against /dev/null", () => {
  // Built by concatenation so this fixture isn't itself flagged as a live key by
  // push-protection / scanners; the runtime value is a normal Stripe-shaped key.
  const stripeKey = "sk_" + "live_abcdefghijklmnopqrstuvwx";
  const diff = `diff --git a/.env b/.env
new file mode 100644
--- /dev/null
+++ b/.env
@@ -0,0 +1,1 @@
+STRIPE_KEY=${stripeKey}
`;
  const findings = scanDiff(diff);
  assert.ok(findings.some((f) => f.ruleId === "stripe-secret-key" && f.file === ".env"));
});
