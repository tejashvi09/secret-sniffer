/**
 * The detection rules. Two kinds live here:
 *
 *   1. Known-shape rules — provider keys that have a fixed, recognisable format
 *      (an AWS access key is always AKIA + 16 upper-case/digits). These are high
 *      precision: if the shape matches, it really is that kind of key.
 *   2. An entropy-gated rule — a value assigned to something named like a secret
 *      ("api_key = '…'"), kept only if the value looks random enough to be real.
 *      This catches the keys that don't have a vendor prefix.
 *
 * Each rule carries the advice a developer actually needs once something is
 * found: a leaked key is only truly handled once it's rotated, not just deleted.
 */

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  /** Matched globally against each line. Capture group `group` is the secret. */
  pattern: RegExp;
  /** Which capture group holds the secret value (0 = the whole match). */
  group?: number;
  /** If set, the matched value is kept only when its entropy is at least this. */
  minEntropy?: number;
  advice: string;
}

/** Order matters only for display; scanning applies them all. */
export const RULES: Rule[] = [
  {
    id: "aws-access-key-id",
    title: "AWS access key ID",
    severity: "critical",
    pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
    advice: "Deactivate and delete this key in IAM, then issue a new one. Never commit AWS keys — use roles or a secrets manager.",
  },
  {
    id: "aws-secret-access-key",
    title: "AWS secret access key",
    severity: "critical",
    pattern: /aws.{0,40}?['"]([A-Za-z0-9/+=]{40})['"]/gi,
    group: 1,
    minEntropy: 4.0,
    advice: "This is the secret half of an AWS key pair — rotate the whole pair in IAM immediately.",
  },
  {
    id: "github-pat",
    title: "GitHub personal access token",
    severity: "critical",
    pattern: /\b(ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{59,})\b/g,
    advice: "Revoke this token in GitHub → Settings → Developer settings → Personal access tokens, then create a new one.",
  },
  {
    id: "github-oauth",
    title: "GitHub OAuth / app token",
    severity: "high",
    pattern: /\b(gh[ousr]_[0-9A-Za-z]{36})\b/g,
    advice: "Revoke this token from the issuing OAuth app or installation and rotate it.",
  },
  {
    id: "stripe-secret-key",
    title: "Stripe secret key",
    severity: "critical",
    pattern: /\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b/g,
    advice: "Roll this key in the Stripe dashboard right away — a live secret key can move real money.",
  },
  {
    id: "google-api-key",
    title: "Google API key",
    severity: "high",
    pattern: /\b(AIza[0-9A-Za-z_\-]{35})\b/g,
    advice: "Regenerate the key in the Google Cloud console and restrict it to the APIs and referrers you actually use.",
  },
  {
    id: "slack-token",
    title: "Slack token",
    severity: "high",
    pattern: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
    advice: "Revoke this token in your Slack app settings and reinstall the app to mint a fresh one.",
  },
  {
    id: "slack-webhook",
    title: "Slack incoming webhook URL",
    severity: "medium",
    pattern: /(https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9\/]+)/g,
    advice: "Delete this webhook in Slack and create a new one — anyone with the URL can post to the channel.",
  },
  {
    id: "npm-token",
    title: "npm access token",
    severity: "high",
    pattern: /\b(npm_[0-9A-Za-z]{36})\b/g,
    advice: "Revoke this token with `npm token revoke` and generate a new one.",
  },
  {
    id: "private-key-block",
    title: "Private key block",
    severity: "critical",
    pattern: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/g,
    advice: "A private key was committed. Treat it as compromised: generate a new key pair and replace it everywhere it's used.",
  },
  {
    id: "jwt",
    title: "JSON Web Token",
    severity: "medium",
    pattern: /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g,
    advice: "A bearer token is a live credential. If it's a real one, invalidate the session and don't store tokens in source.",
  },
  {
    id: "basic-auth-in-url",
    title: "Password in a URL",
    severity: "high",
    pattern: /[a-zA-Z][a-zA-Z0-9+.\-]*:\/\/[^/\s:@]+:([^/\s:@]{3,})@/g,
    group: 1,
    advice: "Credentials embedded in a connection string leak with every log line. Move them to an environment variable.",
  },
  {
    id: "generic-secret-assignment",
    title: "Hard-coded secret",
    severity: "high",
    pattern: /(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']([^"']{12,})["']/gi,
    group: 1,
    minEntropy: 3.5,
    advice: "This looks like a real secret assigned in source. Move it to an environment variable or secrets manager, and rotate the value.",
  },
];
