// Recovery key (docs/protocol.md §10). An Ed25519 key whose 32-byte seed is
// split 2-of-3 with Shamir secret sharing (shamir-secret-sharing, audited).
// The key can only sign one kind of root change: adding an owner. It never
// decrypts anything.
import { combine, split } from "shamir-secret-sharing";

import { EFF_LARGE } from "../generator/wordlist";
import { Builder } from "./enc";
import { s, wipe } from "./sodium";

export const SHARES = 3;
export const THRESHOLD = 2;
const SHARE_LEN = 33; // seed (32) + x-coordinate (1)
const CHECK_LEN = 2;
const WORDS = 22; // ceil((33 + 2) * 8 / log2(7776))

export function newRecoveryKey(): { publicKey: Uint8Array; seed: Uint8Array } {
  const seed = s().randombytes_buf(32);
  return { publicKey: s().crypto_sign_seed_keypair(seed).publicKey, seed };
}

export async function splitSeed(seed: Uint8Array): Promise<Uint8Array[]> {
  return split(seed, SHARES, THRESHOLD);
}

/** Rebuilds the key pair from at least two shares. Wrong shares give a wrong key, never an error. */
export async function combineShares(shares: Uint8Array[]): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }> {
  if (shares.length < THRESHOLD) throw new Error("two shares are needed");
  const seed = await combine(shares);
  const kp = s().crypto_sign_seed_keypair(seed);
  wipe(seed);
  return { publicKey: kp.publicKey, privateKey: kp.privateKey };
}

function check(share: Uint8Array): Uint8Array {
  return s().crypto_generichash(32, new Builder("sp1-share").bytes(share).out(), null).subarray(0, CHECK_LEN);
}

/** A share as 22 EFF words: share ‖ 2-byte checksum, in base 7776. */
export function shareToWords(share: Uint8Array): string {
  if (share.length !== SHARE_LEN) throw new Error("bad share length");
  const payload = new Uint8Array([...share, ...check(share)]);
  let n = 0n;
  for (const b of payload) n = (n << 8n) | BigInt(b);
  const out: string[] = [];
  for (let i = 0; i < WORDS; i++) {
    out.unshift(EFF_LARGE[Number(n % 7776n)]!);
    n /= 7776n;
  }
  return out.join(" ");
}

export class ShareWordsError extends Error {}

/** Parses typed share words. A typo almost always fails the checksum. */
export function wordsToShare(text: string): Uint8Array {
  const words = text.toLowerCase().trim().split(/\s+/).filter(Boolean);
  if (words.length !== WORDS) throw new ShareWordsError(`A share has ${WORDS} words; you typed ${words.length}.`);
  let n = 0n;
  for (const w of words) {
    const i = EFF_LARGE.indexOf(w);
    if (i < 0) throw new ShareWordsError(`“${w}” isn't a share word. Check the spelling.`);
    n = n * 7776n + BigInt(i);
  }
  const payload = new Uint8Array(SHARE_LEN + CHECK_LEN);
  for (let i = payload.length - 1; i >= 0; i--) {
    payload[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  if (n !== 0n) throw new ShareWordsError("These words don't form a share.");
  const share = payload.slice(0, SHARE_LEN);
  if (!s().memcmp(check(share), payload.subarray(SHARE_LEN))) throw new ShareWordsError("The words don't check out. One of them is probably mistyped.");
  return share;
}

/** What the server keeps about a share, and what a custodian types to confirm it. */
export function shareFingerprint(share: Uint8Array): string {
  const h = s().crypto_generichash(32, new Builder("sp1-share-fp").bytes(share).out(), null);
  return s().to_hex(h.subarray(0, 8)).toUpperCase().match(/.{4}/g)!.join(" ");
}

/** Recovery authorizes one owner invite for one recovery request (§10). */
export function recoveryInviteMessage(requestId: string, email: string, bkHash: Uint8Array): Uint8Array {
  return new Builder("sp1-recovery-invite").str(requestId).str(email).bytes(bkHash).out();
}
