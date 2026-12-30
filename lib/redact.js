/**
 * Showing a finding without leaking the secret itself. A scanner that printed
 * the full key into your terminal, your CI logs or a bug report would just move
 * the leak somewhere new. So everything the tool shows a human is redacted:
 * enough to recognise which value it is, never enough to use it.
 */
/**
 * Mask a secret for display: keep a few characters at each end so you can still
 * recognise it, and replace the middle with a dot run. Short values are masked
 * almost entirely, because the ends alone could give too much away.
 */
export function redact(secret) {
    const len = secret.length;
    if (len === 0)
        return "";
    if (len <= 8)
        return secret[0] + "•".repeat(Math.max(1, len - 1));
    const head = secret.slice(0, 4);
    const tail = secret.slice(-4);
    const middle = "•".repeat(Math.min(10, len - 8));
    return `${head}${middle}${tail}`;
}
