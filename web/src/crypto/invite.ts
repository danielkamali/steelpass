// Invite binding (docs/protocol.md §4). The inviter's device picks a binding
// key (bk), seals it to every owner, and puts it only in the link fragment.
// The new person MACs their public keys with bk; an owner's device checks the
// MAC before signing their directory entry, so the server can't slip in keys
// of its own choosing.
import { b32decode, b32encode } from "./base32";
import { Builder } from "./enc";
import { CryptoError, s } from "./sodium";

export function newBindingKey(): Uint8Array {
  return s().crypto_auth_keygen();
}

export function sealBindingKey(bk: Uint8Array, ownerBoxPk: Uint8Array): Uint8Array {
  return s().crypto_box_seal(bk, ownerBoxPk);
}

export function openBindingKey(sealed: Uint8Array, boxPk: Uint8Array, boxSk: Uint8Array): Uint8Array {
  try {
    return s().crypto_box_seal_open(sealed, boxPk, boxSk);
  } catch {
    throw new CryptoError();
  }
}

function macMessage(userId: string, email: string, boxPk: Uint8Array, signPk: Uint8Array): Uint8Array {
  return new Builder("sp1-invite").str(userId).str(email).bytes(boxPk).bytes(signPk).out();
}

export function inviteMac(bk: Uint8Array, userId: string, email: string, boxPk: Uint8Array, signPk: Uint8Array): Uint8Array {
  return s().crypto_auth(macMessage(userId, email, boxPk, signPk), bk);
}

export function verifyInviteMac(mac: Uint8Array, bk: Uint8Array, userId: string, email: string, boxPk: Uint8Array, signPk: Uint8Array): boolean {
  if (mac.length !== 32) return false;
  return s().crypto_auth_verify(mac, macMessage(userId, email, boxPk, signPk), bk);
}

export interface InviteLink {
  token: string;
  bk: Uint8Array | null; // null for founding-owner (bootstrap) links
  genesisPrefix: Uint8Array | null; // first 16 bytes of the genesis hash
}

/** https://host/i#<token>.<bk>.<genesis prefix>, all in the fragment. */
export function inviteFragment(token: string, bk: Uint8Array, genesisHash: Uint8Array): string {
  return `${token}.${b32encode(bk)}.${b32encode(genesisHash.subarray(0, 16))}`;
}

export function parseInviteFragment(fragment: string): InviteLink {
  const parts = fragment.replace(/^#/, "").split(".");
  const token = parts[0] ?? "";
  if (!/^[A-Z2-7]{32}$/.test(token)) throw new Error("invite link is not valid");
  if (parts.length === 1) return { token, bk: null, genesisPrefix: null };
  if (parts.length !== 3) throw new Error("invite link is not valid");
  const bk = b32decode(parts[1]!);
  const genesisPrefix = b32decode(parts[2]!);
  if (bk.length !== 32 || genesisPrefix.length !== 16) throw new Error("invite link is not valid");
  return { token, bk, genesisPrefix };
}
