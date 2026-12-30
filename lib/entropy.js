/**
 * Shannon entropy — a measure of how unpredictable a string's characters are,
 * in bits per character. A random API key is close to the maximum for its
 * alphabet (~4-6 bits/char); an English word or a repeated placeholder is much
 * lower (~2-3). That gap is what lets us tell a real secret from a word like
 * "password" without knowing what the secret is.
 */
/** Shannon entropy of a string, in bits per character. Empty string is 0. */
export function shannonEntropy(value) {
    if (value.length === 0)
        return 0;
    const counts = new Map();
    for (const ch of value)
        counts.set(ch, (counts.get(ch) ?? 0) + 1);
    let bits = 0;
    for (const count of counts.values()) {
        const p = count / value.length;
        bits -= p * Math.log2(p);
    }
    return bits;
}
/**
 * A rough "does this look random?" test. We look at entropy, length and the
 * size of the alphabet used, because a short or low-variety string can score
 * high on entropy alone (e.g. "ab" is 1.0 bit/char but obviously not a secret).
 */
export function looksRandom(value, minEntropy = 3.5, minLength = 16) {
    if (value.length < minLength)
        return false;
    const distinct = new Set(value).size;
    if (distinct < 10)
        return false;
    return shannonEntropy(value) >= minEntropy;
}
