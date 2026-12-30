import test from "node:test";
import assert from "node:assert/strict";

import { shannonEntropy, looksRandom } from "../src/index.js";

test("entropy of an empty or single-character-repeat string is 0", () => {
  assert.equal(shannonEntropy(""), 0);
  assert.equal(shannonEntropy("aaaaaa"), 0);
});

test("entropy of a two-symbol even split is 1 bit per character", () => {
  assert.equal(shannonEntropy("abab"), 1);
});

test("a random-looking key scores much higher than an English word", () => {
  const key = "A7f9Qz2Lp0Rx8Vn4Kd6Wc3Jt1Yb5Mh";
  assert.ok(shannonEntropy(key) > 4, "a mixed-alphabet key should exceed 4 bits/char");
  assert.ok(shannonEntropy("password") < 3.5, "a dictionary word should stay low");
  assert.ok(shannonEntropy(key) > shannonEntropy("password"));
});

test("looksRandom accepts a real-looking secret and rejects weak ones", () => {
  assert.equal(looksRandom("A7f9Qz2Lp0Rx8Vn4Kd6Wc3Jt1Yb5Mh"), true);
  assert.equal(looksRandom("password123"), false, "too short / too low entropy");
  assert.equal(looksRandom("aaaaaaaaaaaaaaaaaaaa"), false, "long but no variety");
});
