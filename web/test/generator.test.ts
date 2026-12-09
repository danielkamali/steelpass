import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { initSodium } from "../src/crypto/sodium";
import { charsets, passphrase, passphraseEntropy, PASSPHRASE_DEFAULTS, randomEntropy, randomPassword, RANDOM_DEFAULTS, strengthLabel, uniform, type RandomOptions } from "../src/generator/generate";
import { checkMasterPassword, estimateBits, meterReading } from "../src/generator/masterPassword";
import { EFF_LARGE } from "../src/generator/wordlist";

await initSodium();

const LOOKALIKES = /[Il1O0o]/;

/** Upper critical values of chi-squared at alpha = 1e-6 (Wilson–Hilferty approximation). */
function chi2Critical(df: number): number {
  const z = 4.753; // one-sided z for 1e-6
  return df * (1 - 2 / (9 * df) + z * Math.sqrt(2 / (9 * df))) ** 3;
}

function chi2(counts: Map<string, number>, alphabet: string, total: number): number {
  const expected = total / alphabet.length;
  let x = 0;
  for (const c of alphabet) x += ((counts.get(c) ?? 0) - expected) ** 2 / expected;
  return x;
}

describe("random passwords", () => {
  test("length, charset and required sets always hold (10,000 random option sets)", () => {
    for (let i = 0; i < 10_000; i++) {
      const o: RandomOptions = {
        length: 8 + uniform(121),
        lower: uniform(2) === 1,
        upper: uniform(2) === 1,
        digits: uniform(2) === 1,
        symbols: uniform(2) === 1,
        noLookAlikes: uniform(2) === 1,
      };
      if (!o.lower && !o.upper && !o.digits && !o.symbols) o.lower = true;
      const pw = randomPassword(o);
      const sets = charsets(o);
      const pool = sets.join("");
      assert.equal(pw.length, o.length);
      assert.ok([...pw].every((c) => pool.includes(c)), "character outside the enabled sets");
      assert.ok(sets.every((set) => [...pw].some((c) => set.includes(c))), "an enabled set is missing");
      if (o.noLookAlikes) assert.ok(!LOOKALIKES.test(pw), "look-alike character present");
    }
  });

  test("bounds are enforced", () => {
    assert.throws(() => randomPassword({ ...RANDOM_DEFAULTS, length: 7 }));
    assert.throws(() => randomPassword({ ...RANDOM_DEFAULTS, length: 129 }));
    assert.throws(() => randomPassword({ ...RANDOM_DEFAULTS, lower: false, upper: false, digits: false, symbols: false }));
  });

  test("no modulo bias: character frequencies pass chi-squared over 400,000 characters", () => {
    const o = { ...RANDOM_DEFAULTS, length: 40 };
    const pool = charsets(o).join("");
    const counts = new Map<string, number>();
    let total = 0;
    for (let i = 0; i < 10_000; i++) {
      for (const c of randomPassword(o)) {
        counts.set(c, (counts.get(c) ?? 0) + 1);
        total++;
      }
    }
    const x = chi2(counts, pool, total);
    assert.ok(x < chi2Critical(pool.length - 1), `chi-squared ${x.toFixed(1)} too high for df ${pool.length - 1}`);
  });

  test("uniform() is unbiased for a range that isn't a power of two", () => {
    const n = 7776; // EFF list size: 2^32 mod 7776 != 0, so plain modulo would be biased
    const buckets = 36;
    const counts = new Array<number>(buckets).fill(0);
    const draws = 360_000;
    for (let i = 0; i < draws; i++) counts[Math.floor((uniform(n) * buckets) / n)]!++;
    const expected = draws / buckets;
    const x = counts.reduce((a, c) => a + (c - expected) ** 2 / expected, 0);
    assert.ok(x < chi2Critical(buckets - 1), `chi-squared ${x.toFixed(1)}`);
  });

  test("entropy is computed from the real pool, minus the required-set rule", () => {
    const naive = 20 * Math.log2(70); // 24 + 24 + 8 + 14 characters
    const bits = randomEntropy(RANDOM_DEFAULTS);
    assert.ok(bits < naive && bits > naive - 1, `got ${bits}`);
    assert.ok(Math.abs(randomEntropy({ ...RANDOM_DEFAULTS, upper: false, digits: false, symbols: false }) - 20 * Math.log2(24)) < 1e-9);
    assert.ok(randomEntropy({ ...RANDOM_DEFAULTS, length: 128, noLookAlikes: false }) > 790);
    assert.equal(strengthLabel(bits), "Very strong");
  });
});

describe("passphrases", () => {
  const words = new Set(EFF_LARGE);

  test("list is the 7,776-word EFF list", () => {
    assert.equal(EFF_LARGE.length, 7776);
    assert.equal(words.size, 7776);
  });

  test("only words from the list, right count, separator and options", () => {
    for (let i = 0; i < 2000; i++) {
      const n = 4 + uniform(7);
      const sep = (["-", ".", "_", " "] as const)[uniform(4)]!;
      const cap = uniform(2) === 1;
      const digit = uniform(2) === 1;
      let p = passphrase({ words: n, separator: sep, capitalize: cap, trailingDigit: digit });
      if (digit) {
        assert.match(p, /[0-9]$/);
        p = p.slice(0, -1);
      }
      // Some EFF words contain "-", so split on the separator only when it can't collide.
      if (sep !== "-") {
        const parts = p.split(sep);
        assert.equal(parts.length, n);
        for (const w of parts) {
          assert.ok(words.has(w.toLowerCase()), `not a list word: ${w}`);
          if (cap) assert.equal(w[0], w[0]!.toUpperCase());
        }
      }
    }
    assert.throws(() => passphrase({ ...PASSPHRASE_DEFAULTS, words: 3 }));
    assert.throws(() => passphrase({ ...PASSPHRASE_DEFAULTS, words: 11 }));
  });

  test("entropy: 12.9 bits per word", () => {
    assert.ok(Math.abs(passphraseEntropy(PASSPHRASE_DEFAULTS) - 5 * 12.925) < 0.01);
  });
});

describe("master password rule", () => {
  test("design's estimate and thresholds", () => {
    assert.equal(estimateBits("abc"), Math.round(3 * Math.log2(26)));
    assert.equal(checkMasterPassword("short1!A"), "mpShort");
    assert.equal(checkMasterPassword("aaaaaaaaaaaaaaaa"), "mpRepeat");
    assert.equal(checkMasterPassword("Password1234!!xy"), "mpRun"); // classes say 105 bits; "1234" gives it away
    assert.equal(checkMasterPassword("Passw0rd-Tz4!Hq8W"), "mpCommon");
    assert.equal(checkMasterPassword("qwertyuiopASDF12"), "mpRun");
    assert.equal(checkMasterPassword("Umoja-Logistics-2026!", ["Umoja", "Logistics"]), "mpPersonal");
    assert.equal(checkMasterPassword("abababababababab"), "mpFew");
    assert.equal(checkMasterPassword("quietharborlamp"), "mpWeak"); // no pattern, 71 bits
    // Part of the person's own email (what the local demo tripped over).
    const eric = ["Test Org", ..."eric.habimana@example.org".split(/[@.]/)];
    assert.equal(checkMasterPassword("harbor lantern quiet 82 Mosaic eric", eric), "mpPersonal");
    assert.equal(checkMasterPassword("harbor lantern quiet 82 Mosaic tide", eric), null);
    // The meter never calls a refused password strong.
    assert.deepEqual(meterReading("harbor lantern quiet 82 Mosaic eric", eric), { bits: 20, guessable: true });
    assert.equal(meterReading("harbor lantern quiet 82 Mosaic tide", eric).guessable, false);
    assert.equal(meterReading("", eric).guessable, false);
    assert.equal(checkMasterPassword("harbor lantern quiet 82 Mosaic"), null);
    assert.equal(checkMasterPassword("Tz4!Hq8Wn#Kc2Xb%"), null);
  });
});
