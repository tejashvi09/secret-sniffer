/** Secret Sniffer — public API. Find leaked secrets in code and git diffs. */

export { shannonEntropy, looksRandom } from "./entropy.js";
export { redact } from "./redact.js";
export { RULES } from "./rules.js";
export type { Rule, Severity } from "./rules.js";
export { scanText, scanDiff, worstSeverity, SEVERITY_RANK } from "./scan.js";
export type { Finding } from "./scan.js";
