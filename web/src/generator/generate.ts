// Password generator (client-side only). Randomness is libsodium's
// randombytes_uniform, which rejects out-of-range values internally, so
// there is no modulo bias. Nothing is stored and there is no history
// (decision A12); callers drop the value on lock and navigation.
import { s } from "../crypto/sodium";
import { EFF_LARGE } from "./wordlist";

export interface RandomOptions {
  length: number; // 8..128
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  noLookAlikes: boolean; // drops I l 1 O 0 o
}

export interface PassphraseOptions {
  words: number; // 4..10
  separator: "-" | "." | "_" | " ";
  capitalize: boolean;
  trailingDigit: boolean;
}

export const RANDOM_DEFAULTS: RandomOptions = { length: 20, lower: true, upper: true, digits: true, symbols: true, noLookAlikes: true };
export const PASSPHRASE_DEFAULTS: PassphraseOptions = { words: 5, separator: "-", capitalize: true, trailingDigit: false };

const SETS = {
  lower: ["abcdefghijkmnpqrstuvwxyz", "lo"],
  upper: ["ABCDEFGHJKLMNPQRSTUVWXYZ", "IO"],
  digits: ["23456789", "01"],
  symbols: ["!@#$%^&*-_+=?~", ""],
} as const;

type SetName = keyof typeof SETS;

/** The character sets a given option set uses, in a fixed order. */
export function charsets(o: RandomOptions): string[] {
  return (Object.keys(SETS) as SetName[])
    .filter((k) => o[k])
    .map((k) => SETS[k][0] + (o.noLookAlikes ? "" : SETS[k][1]));
}

export function uniform(n: number): number {
  if (!Number.isInteger(n) || n < 1 || n > 0xffffffff) throw new RangeError("uniform: bad range");
  return s().randombytes_uniform(n);
}

function checkRandom(o: RandomOptions): string[] {
  if (!Number.isInteger(o.length) || o.length < 8 || o.length > 128) throw new RangeError("length must be 8 to 128");
  const sets = charsets(o);
  if (sets.length === 0) throw new RangeError("turn on at least one character type");
  return sets;
}

/**
 * Draws every character uniformly from the union of enabled sets, then
 * rejects and redraws the whole password if any enabled set is missing.
 * Every valid password stays equally likely (no "insert one of each" trick).
 */
export function randomPassword(o: RandomOptions): string {
  const sets = checkRandom(o);
  const pool = sets.join("");
  for (;;) {
    let pw = "";
    for (let i = 0; i < o.length; i++) pw += pool[uniform(pool.length)];
    if (sets.every((set) => [...pw].some((c) => set.includes(c)))) return pw;
  }
}

export function passphrase(o: PassphraseOptions): string {
  if (!Number.isInteger(o.words) || o.words < 4 || o.words > 10) throw new RangeError("words must be 4 to 10");
  const words: string[] = [];
  for (let i = 0; i < o.words; i++) {
    const w = EFF_LARGE[uniform(EFF_LARGE.length)]!;
    words.push(o.capitalize ? w[0]!.toUpperCase() + w.slice(1) : w);
  }
  return words.join(o.separator) + (o.trailingDigit ? String(uniform(10)) : "");
}

/**
 * Exact entropy of randomPassword: log2 of the number of passwords that
 * contain every enabled set, counted by inclusion–exclusion.
 */
export function randomEntropy(o: RandomOptions): number {
  const sets = checkRandom(o);
  const pool = sets.reduce((a, x) => a + x.length, 0);
  let count = 0n;
  for (let mask = 0; mask < 1 << sets.length; mask++) {
    let excluded = 0;
    let bits = 0;
    for (let i = 0; i < sets.length; i++) {
      if (mask & (1 << i)) {
        excluded += sets[i]!.length;
        bits++;
      }
    }
    const term = BigInt(pool - excluded) ** BigInt(o.length);
    count += bits % 2 === 0 ? term : -term;
  }
  return log2(count);
}

export function passphraseEntropy(o: PassphraseOptions): number {
  return o.words * Math.log2(EFF_LARGE.length) + (o.trailingDigit ? Math.log2(10) : 0);
}

function log2(n: bigint): number {
  if (n <= 0n) return 0;
  const bits = n.toString(2).length;
  const shift = Math.max(0, bits - 53);
  return shift + Math.log2(Number(n >> BigInt(shift)));
}

/** Labels from the design: under 50 weak, under 80 fair, under 110 strong. */
export function strengthLabel(bits: number): "Weak" | "Fair" | "Strong" | "Very strong" {
  return bits < 50 ? "Weak" : bits < 80 ? "Fair" : bits < 110 ? "Strong" : "Very strong";
}
