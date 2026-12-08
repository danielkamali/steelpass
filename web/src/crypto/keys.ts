// User keys (docs/protocol.md §2, §3): an X25519 box key pair and an Ed25519
// signing key pair. The private halves plus the pinned genesis root hash form
// the "bundle", sealed twice: under a key from the master password and under
// a key from the recovery code.
import { crockfordDecode, crockfordEncode } from "./base32";
import { Builder } from "./enc";
import { CryptoError, s, wipe } from "./sodium";

export interface KdfParams {
  ops: number;
  mem: number;
}

export interface UserSecrets {
  boxSk: Uint8Array; // 32
  signSk: Uint8Array; // 64
  genesis: Uint8Array; // 32: the organization root this person trusts
}

export interface UserPublic {
  boxPk: Uint8Array;
  signPk: Uint8Array;
}

export const BUNDLE_LEN = 32 + 64 + 32;
export const WRAPPED_BUNDLE_LEN = 1 + 24 + BUNDLE_LEN + 16;

/** Decision P3: MODERATE by default; INTERACTIVE only if memory runs out. */
export function kdfDefault(): KdfParams {
  return { ops: s().crypto_pwhash_OPSLIMIT_MODERATE, mem: s().crypto_pwhash_MEMLIMIT_MODERATE };
}
export function kdfFallback(): KdfParams {
  return { ops: s().crypto_pwhash_OPSLIMIT_INTERACTIVE, mem: s().crypto_pwhash_MEMLIMIT_INTERACTIVE };
}

export function generateUserKeys(genesis: Uint8Array): { pub: UserPublic; secrets: UserSecrets } {
  const box = s().crypto_box_keypair();
  const sign = s().crypto_sign_keypair();
  return {
    pub: { boxPk: box.publicKey, signPk: sign.publicKey },
    secrets: { boxSk: box.privateKey, signSk: sign.privateKey, genesis: genesis.slice() },
  };
}

export function newSalt(): Uint8Array {
  return s().randombytes_buf(s().crypto_pwhash_SALTBYTES);
}

/** Derives a 32-byte key-encryption key with Argon2id. */
export function deriveKek(secret: string | Uint8Array, salt: Uint8Array, p: KdfParams): Uint8Array {
  const input = typeof secret === "string" ? new TextEncoder().encode(secret.normalize("NFKC")) : secret;
  try {
    return s().crypto_pwhash(32, input, salt, p.ops, p.mem, s().crypto_pwhash_ALG_ARGON2ID13);
  } finally {
    if (typeof secret === "string") wipe(input);
  }
}

function bundleAd(userId: string, purpose: "mp" | "rc"): Uint8Array {
  return new Builder("sp1-bundle").str(userId).str(purpose).out();
}

export function sealBundle(kek: Uint8Array, userId: string, purpose: "mp" | "rc", sec: UserSecrets): Uint8Array {
  const plain = new Uint8Array(BUNDLE_LEN);
  plain.set(sec.boxSk, 0);
  plain.set(sec.signSk, 32);
  plain.set(sec.genesis, 96);
  const nonce = s().randombytes_buf(24);
  const ct = s().crypto_aead_xchacha20poly1305_ietf_encrypt(plain, bundleAd(userId, purpose), null, nonce, kek);
  wipe(plain);
  const out = new Uint8Array(1 + 24 + ct.length);
  out[0] = 1;
  out.set(nonce, 1);
  out.set(ct, 25);
  return out;
}

export function openBundle(kek: Uint8Array, userId: string, purpose: "mp" | "rc", wrapped: Uint8Array): UserSecrets {
  if (wrapped.length !== WRAPPED_BUNDLE_LEN || wrapped[0] !== 1) throw new CryptoError();
  let plain: Uint8Array;
  try {
    plain = s().crypto_aead_xchacha20poly1305_ietf_decrypt(null, wrapped.subarray(25), bundleAd(userId, purpose), wrapped.subarray(1, 25), kek);
  } catch {
    throw new CryptoError();
  }
  const sec = { boxSk: plain.slice(0, 32), signSk: plain.slice(32, 96), genesis: plain.slice(96, 128) };
  wipe(plain);
  return sec;
}

export function wipeSecrets(sec: UserSecrets | null | undefined): void {
  if (sec) wipe(sec.boxSk, sec.signSk, sec.genesis);
}

/** Box public key from the private key, used to check a bundle after opening it. */
export function boxPublic(sec: UserSecrets): Uint8Array {
  return s().crypto_scalarmult_base(sec.boxSk);
}

/** Recovery code (decision B7): 128 random bits, shown once in groups. */
export function newRecoveryCode(): { bytes: Uint8Array; text: string } {
  const bytes = s().randombytes_buf(16);
  const t = crockfordEncode(bytes);
  return { bytes, text: t.match(/.{1,5}/g)!.join("-") };
}

export function parseRecoveryCode(text: string): Uint8Array {
  const b = crockfordDecode(text);
  if (b.length !== 16) throw new Error("recovery code has the wrong length");
  return b;
}
