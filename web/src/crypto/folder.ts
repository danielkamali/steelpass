// Folder keys, signed key wraps and rotation (docs/protocol.md §3, §5.7–5.9).
// crypto_box_seal is anonymous, so every wrap is also signed by the person
// who made it; otherwise the server could hand you a key it knows.
import { Builder } from "./enc";
import { decryptPart, encryptPart, type Secret, type Summary } from "./entry";
import { CryptoError, s, wipe } from "./sodium";

export function newFolderKey(): Uint8Array {
  return s().crypto_aead_xchacha20poly1305_ietf_keygen();
}

export function genesisMessage(folderId: string, creatorId: string): Uint8Array {
  return new Builder("sp1-folder").str(folderId).str(creatorId).out();
}

export function signGenesis(folderId: string, creatorId: string, signSk: Uint8Array): Uint8Array {
  return s().crypto_sign_detached(genesisMessage(folderId, creatorId), signSk);
}

export function verifyGenesis(folderId: string, creatorId: string, sig: Uint8Array, creatorSignPk: Uint8Array): boolean {
  return verify(sig, genesisMessage(folderId, creatorId), creatorSignPk);
}

export function wrapMessage(folderId: string, keyVersion: number, recipientId: string, sealed: Uint8Array): Uint8Array {
  return new Builder("sp1-wrap").str(folderId).u64(keyVersion).str(recipientId).bytes(sealed).out();
}

export interface Wrap {
  userId: string;
  sealed: Uint8Array;
  wrapSig: Uint8Array;
}

export function wrapKey(key: Uint8Array, folderId: string, keyVersion: number, recipientId: string, recipientBoxPk: Uint8Array, wrapperSignSk: Uint8Array): Wrap {
  const sealed = s().crypto_box_seal(key, recipientBoxPk);
  const wrapSig = s().crypto_sign_detached(wrapMessage(folderId, keyVersion, recipientId, sealed), wrapperSignSk);
  return { userId: recipientId, sealed, wrapSig };
}

/**
 * Opens a wrapped folder key. wrapperSignPk must come from a verified
 * directory entry, and the caller must already have checked that the
 * wrapper was allowed to wrap (acceptableWrapper).
 */
export function openWrap(w: Wrap, folderId: string, keyVersion: number, me: { id: string; boxPk: Uint8Array; boxSk: Uint8Array }, wrapperSignPk: Uint8Array): Uint8Array {
  if (w.userId !== me.id) throw new CryptoError();
  if (!verify(w.wrapSig, wrapMessage(folderId, keyVersion, me.id, w.sealed), wrapperSignPk)) throw new CryptoError();
  let key: Uint8Array;
  try {
    key = s().crypto_box_seal_open(w.sealed, me.boxPk, me.boxSk);
  } catch {
    throw new CryptoError();
  }
  if (key.length !== 32) throw new CryptoError();
  return key;
}

/**
 * Who may have wrapped a key (§3): the folder creator for version 1;
 * afterwards an owner or editor per the server's membership list. The
 * second rule trusts the server's role data; see the threat model.
 */
export function acceptableWrapper(keyVersion: number, wrappedBy: string, creatorId: string, wrapperRole: string | undefined): boolean {
  if (keyVersion === 1) return wrappedBy === creatorId;
  return wrapperRole === "owner" || wrapperRole === "editor";
}

export interface StoredEntry {
  id: string;
  keyVersion: number;
  summary: Uint8Array;
  secret: Uint8Array;
}

export interface Rotation {
  newVersion: number;
  newKey: Uint8Array;
  entries: { id: string; summary: Uint8Array; secret: Uint8Array }[];
  wraps: Wrap[];
}

/**
 * Rotates a folder: new key, every entry re-encrypted with fresh nonces and
 * the new version in its associated data, and the key wrapped for each
 * remaining member. Fails without side effects if any entry can't be opened.
 */
export function rotateFolder(input: {
  folderId: string;
  oldKey: Uint8Array;
  oldVersion: number;
  entries: StoredEntry[];
  members: { userId: string; boxPk: Uint8Array }[];
  signSk: Uint8Array;
}): Rotation {
  const newVersion = input.oldVersion + 1;
  const newKey = newFolderKey();
  const entries = input.entries.map((e) => {
    if (e.keyVersion !== input.oldVersion) throw new CryptoError();
    const sum = decryptPart<Summary>(input.oldKey, input.folderId, e.id, e.keyVersion, "summary", e.summary);
    const sec = decryptPart<Secret>(input.oldKey, input.folderId, e.id, e.keyVersion, "secret", e.secret);
    return {
      id: e.id,
      summary: encryptPart(newKey, input.folderId, e.id, newVersion, "summary", sum),
      secret: encryptPart(newKey, input.folderId, e.id, newVersion, "secret", sec),
    };
  });
  const wraps = input.members.map((m) => wrapKey(newKey, input.folderId, newVersion, m.userId, m.boxPk, input.signSk));
  return { newVersion, newKey, entries, wraps };
}

function verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean {
  if (sig.length !== 64 || pk.length !== 32) return false;
  try {
    return s().crypto_sign_verify_detached(sig, msg, pk);
  } catch {
    return false;
  }
}

export { verify as verifySignature };
export { wipe };
