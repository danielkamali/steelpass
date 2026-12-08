import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { combineShares, newRecoveryKey, shareFingerprint, shareToWords, splitSeed, wordsToShare, ShareWordsError } from "../src/crypto/recovery";
import { initSodium, s } from "../src/crypto/sodium";
import { EFF_LARGE } from "../src/generator/wordlist";

await initSodium();

describe("recovery shares", () => {
  test("any two of three rebuild the key; one alone doesn't", async () => {
    const k = newRecoveryKey();
    const shares = await splitSeed(k.seed);
    assert.equal(shares.length, 3);
    for (const [a, b] of [[0, 1], [0, 2], [1, 2], [2, 0]] as const) {
      const r = await combineShares([shares[a]!, shares[b]!]);
      assert.deepEqual(r.publicKey, k.publicKey);
    }
    await assert.rejects(() => combineShares([shares[0]!]));
    // A share from another split yields a different key, never the right one.
    const other = await splitSeed(newRecoveryKey().seed);
    const wrong = await combineShares([shares[0]!, other[1]!]);
    assert.notDeepEqual(wrong.publicKey, k.publicKey);
  });

  test("the rebuilt key signs; the public key verifies", async () => {
    const k = newRecoveryKey();
    const shares = await splitSeed(k.seed);
    const r = await combineShares([shares[2]!, shares[1]!]);
    const msg = new TextEncoder().encode("add owner");
    assert.ok(s().crypto_sign_verify_detached(s().crypto_sign_detached(msg, r.privateKey), msg, k.publicKey));
  });

  test("words round trip, and typos are caught", async () => {
    const shares = await splitSeed(newRecoveryKey().seed);
    for (const sh of shares) {
      const words = shareToWords(sh);
      assert.equal(words.split(" ").length, 22);
      assert.ok(words.split(" ").every((w) => EFF_LARGE.includes(w)));
      assert.deepEqual(wordsToShare(words.toUpperCase().replace(/ /g, "  \n")), sh);
    }
    const words = shareToWords(shares[0]!).split(" ");
    const typo = [...words];
    typo[5] = typo[5] === "abacus" ? "abdomen" : "abacus";
    assert.throws(() => wordsToShare(typo.join(" ")), ShareWordsError);
    assert.throws(() => wordsToShare(words.slice(1).join(" ")), /22 words/);
    assert.throws(() => wordsToShare([...words.slice(1), "notaword"].join(" ")), /isn't a share word/);
  });

  test("fingerprints are stable and distinct", async () => {
    const shares = await splitSeed(newRecoveryKey().seed);
    assert.match(shareFingerprint(shares[0]!), /^[0-9A-F]{4}( [0-9A-F]{4}){3}$/);
    assert.equal(shareFingerprint(shares[0]!), shareFingerprint(shares[0]!.slice()));
    assert.notEqual(shareFingerprint(shares[0]!), shareFingerprint(shares[1]!));
  });
});
