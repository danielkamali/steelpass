// Entry encryption (docs/protocol.md §3). Two parts per entry, each
// XChaCha20-Poly1305 under the folder key, with folder ID, entry ID, key
// version and part name bound as associated data. Swapping any of those
// makes decryption fail.
import { Builder } from "./enc";
import { CryptoError, s, wipe } from "./sodium";

export interface Summary {
  t: string; // title
  u: string; // username
  w: string; // website
}

export interface Secret {
  p: string; // password
  n: string; // notes
}

export type Part = "summary" | "secret";

const PAD_BLOCK = 64;

export function entryAd(folderId: string, entryId: string, keyVersion: number, part: Part): Uint8Array {
  return new Builder("sp1-entry").str(folderId).str(entryId).u64(keyVersion).str(part).out();
}

export function encryptPart(key: Uint8Array, folderId: string, entryId: string, keyVersion: number, part: Part, value: Summary | Secret): Uint8Array {
  const json = new TextEncoder().encode(JSON.stringify(value));
  const padded = s().pad(json, PAD_BLOCK);
  const nonce = s().randombytes_buf(24);
  const ct = s().crypto_aead_xchacha20poly1305_ietf_encrypt(padded, entryAd(folderId, entryId, keyVersion, part), null, nonce, key);
  wipe(json, padded);
  const out = new Uint8Array(1 + 24 + ct.length);
  out[0] = 1;
  out.set(nonce, 1);
  out.set(ct, 25);
  return out;
}

export function decryptPart<T extends Summary | Secret>(key: Uint8Array, folderId: string, entryId: string, keyVersion: number, part: Part, blob: Uint8Array): T {
  if (blob.length < 1 + 24 + 16 || blob[0] !== 1) throw new CryptoError();
  let padded: Uint8Array;
  try {
    padded = s().crypto_aead_xchacha20poly1305_ietf_decrypt(null, blob.subarray(25), entryAd(folderId, entryId, keyVersion, part), blob.subarray(1, 25), key);
  } catch {
    throw new CryptoError();
  }
  let json: Uint8Array | null = null;
  try {
    json = s().unpad(padded, PAD_BLOCK);
    const v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(json)) as T;
    if (!isShape(v, part)) throw new CryptoError();
    return v;
  } catch {
    throw new CryptoError();
  } finally {
    wipe(padded, json);
  }
}

function isShape(v: unknown, part: Part): boolean {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  const keys = part === "summary" ? ["t", "u", "w"] : ["p", "n"];
  return Object.keys(o).length === keys.length && keys.every((k) => typeof o[k] === "string");
}

export interface EncryptedEntry {
  summary: Uint8Array;
  secret: Uint8Array;
}

export function encryptEntry(key: Uint8Array, folderId: string, entryId: string, keyVersion: number, summary: Summary, secret: Secret): EncryptedEntry {
  return {
    summary: encryptPart(key, folderId, entryId, keyVersion, "summary", summary),
    secret: encryptPart(key, folderId, entryId, keyVersion, "secret", secret),
  };
}

/** Random 16-byte ID as 32 hex characters (the server's ID format). */
export function newId(): string {
  return s().to_hex(s().randombytes_buf(16));
}
