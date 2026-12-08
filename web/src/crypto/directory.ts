// Key verification (docs/protocol.md §4). Owners' signing keys form a
// chain of root statements that starts at a genesis hash each person pins
// inside their encrypted key bundle. Every change after genesis needs two
// owners of the previous root (four-eyes in cryptographic form), or the
// recovery key for exactly one kind of change: adding a single owner.
// Directory entries (everyone's public keys) must be signed by an owner.
import { Builder, FormatError, Reader } from "./enc";
import { verifySignature } from "./folder";
import { s } from "./sodium";

export interface Owner {
  userId: string;
  signPk: Uint8Array;
}

export interface RootStatement {
  seq: number;
  prevHash: Uint8Array;
  owners: Owner[];
  recoveryPk: Uint8Array | null;
  issuedAt: number;
}

export interface SignedRoot {
  statement: Uint8Array;
  signatures: Record<string, Uint8Array>; // userId → signature; "recovery" for the recovery key
}

export const ZERO_HASH = new Uint8Array(32);

export function encodeRoot(r: RootStatement): Uint8Array {
  const owners = [...r.owners].sort((a, b) => (a.userId < b.userId ? -1 : a.userId > b.userId ? 1 : 0));
  const set = new Builder();
  for (const o of owners) set.str(o.userId).bytes(o.signPk);
  return new Builder("sp1-root").u64(r.seq).bytes(r.prevHash).bytes(set.out()).bytes(r.recoveryPk ?? new Uint8Array(0)).u64(r.issuedAt).out();
}

export function decodeRoot(b: Uint8Array): RootStatement {
  const rd = new Reader(b);
  rd.label("sp1-root");
  const seq = Number(rd.u64());
  const prevHash = rd.bytes();
  const setBytes = rd.bytes();
  const rec = rd.bytes();
  const issuedAt = Number(rd.u64());
  rd.end();
  const owners: Owner[] = [];
  const sr = new Reader(setBytes);
  while (!sr.done()) owners.push({ userId: sr.str(), signPk: sr.bytes() });
  if (prevHash.length !== 32 || (rec.length !== 0 && rec.length !== 32) || owners.some((o) => o.signPk.length !== 32)) {
    throw new FormatError("bad root field sizes");
  }
  const ids = owners.map((o) => o.userId);
  if (new Set(ids).size !== ids.length || ids.join() !== [...ids].sort().join()) throw new FormatError("owners not sorted and unique");
  return { seq, prevHash, owners, recoveryPk: rec.length ? rec : null, issuedAt };
}

export function hash32(b: Uint8Array): Uint8Array {
  return s().crypto_generichash(32, b, null);
}

export function signRoot(statement: Uint8Array, signSk: Uint8Array): Uint8Array {
  return s().crypto_sign_detached(statement, signSk);
}

export class ChainError extends Error {}

export interface ChainState {
  head: RootStatement;
  headHash: Uint8Array;
  /** owners of every root in the chain, by hex root hash */
  ownersByRoot: Map<string, Owner[]>;
}

function eq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && s().memcmp(a, b);
}

function signedBy(statement: Uint8Array, sig: Uint8Array | undefined, pk: Uint8Array): boolean {
  return sig !== undefined && verifySignature(sig, statement, pk);
}

/**
 * Verifies the whole chain from the pinned genesis hash. Throws ChainError
 * on the first problem; returns the current owner set otherwise.
 */
export function verifyChain(chain: SignedRoot[], pinnedGenesis: Uint8Array): ChainState {
  if (chain.length === 0) throw new ChainError("empty chain");
  const ownersByRoot = new Map<string, Owner[]>();
  let prev: RootStatement | null = null;
  let prevHash: Uint8Array = ZERO_HASH;
  for (const [i, link] of chain.entries()) {
    let r: RootStatement;
    try {
      r = decodeRoot(link.statement);
    } catch {
      throw new ChainError(`root ${i + 1} is malformed`);
    }
    const h = hash32(link.statement);
    if (r.seq !== i + 1 || !eq(r.prevHash, prevHash)) throw new ChainError(`root ${i + 1} is out of order`);
    if (prev === null) {
      if (!eq(h, pinnedGenesis)) throw new ChainError("genesis does not match the pinned organization");
      if (r.owners.length < 2) throw new ChainError("genesis needs at least two owners");
      for (const o of r.owners) {
        if (!signedBy(link.statement, link.signatures[o.userId], o.signPk)) throw new ChainError("genesis lacks a founding owner's signature");
      }
    } else {
      const signers = prev.owners.filter((o) => signedBy(link.statement, link.signatures[o.userId], o.signPk));
      if (signers.length < 2) {
        if (!recoveryStep(prev, r, link)) throw new ChainError(`root ${i + 1} lacks two owner signatures`);
      }
      if (r.owners.length < 2) throw new ChainError(`root ${i + 1} leaves fewer than two owners`);
    }
    ownersByRoot.set(s().to_hex(h), r.owners);
    prev = r;
    prevHash = h;
  }
  return { head: prev!, headHash: prevHash, ownersByRoot };
}

/** Recovery may add exactly one owner, keep everyone else, and must clear the recovery key. */
function recoveryStep(prev: RootStatement, r: RootStatement, link: SignedRoot): boolean {
  if (prev.recoveryPk === null || r.recoveryPk !== null) return false;
  if (!signedBy(link.statement, link.signatures["recovery"], prev.recoveryPk)) return false;
  if (r.owners.length !== prev.owners.length + 1) return false;
  return prev.owners.every((p) => r.owners.some((o) => o.userId === p.userId && eq(o.signPk, p.signPk)));
}

// ---- directory entries ----

export interface DirectoryEntry {
  userId: string;
  email: string;
  boxPk: Uint8Array;
  signPk: Uint8Array;
  issuedAt: number;
  rootHash: Uint8Array;
}

export function encodeDirectory(d: DirectoryEntry): Uint8Array {
  return new Builder("sp1-dir").str(d.userId).str(d.email).bytes(d.boxPk).bytes(d.signPk).u64(d.issuedAt).bytes(d.rootHash).out();
}

export function decodeDirectory(b: Uint8Array): DirectoryEntry {
  const rd = new Reader(b);
  rd.label("sp1-dir");
  const d = { userId: rd.str(), email: rd.str(), boxPk: rd.bytes(), signPk: rd.bytes(), issuedAt: Number(rd.u64()), rootHash: rd.bytes() };
  rd.end();
  if (d.boxPk.length !== 32 || d.signPk.length !== 32 || d.rootHash.length !== 32) throw new FormatError("bad directory field sizes");
  return d;
}

/** Verifies a directory entry against a verified chain. Returns the entry or throws. */
export function verifyDirectory(statement: Uint8Array, signerId: string, sig: Uint8Array, chain: ChainState): DirectoryEntry {
  let d: DirectoryEntry;
  try {
    d = decodeDirectory(statement);
  } catch {
    throw new ChainError("directory entry is malformed");
  }
  const owners = chain.ownersByRoot.get(s().to_hex(d.rootHash));
  const signer = owners?.find((o) => o.userId === signerId);
  if (!signer || !verifySignature(sig, statement, signer.signPk)) throw new ChainError("directory entry is not signed by an owner");
  return d;
}

/** Fingerprint shown at share time: 8 groups of 4 hex characters (§3). */
export function fingerprint(userId: string, boxPk: Uint8Array, signPk: Uint8Array): string[] {
  const h = s().crypto_generichash(32, new Builder("sp1-fp").str(userId).bytes(boxPk).bytes(signPk).out(), null);
  const hex = s().to_hex(h.subarray(0, 16)).toUpperCase();
  return hex.match(/.{4}/g)!;
}

/**
 * The genesis hash to verify the chain against. People who joined by invite
 * pinned it at setup. Founding owners set up before root 1 existed, so their
 * bundle holds zeros: they trust the root 1 that lists their own signing key
 * and carries their own signature, which the server can't forge
 * (docs/protocol.md §5.1).
 */
export function resolveGenesis(pinned: Uint8Array, myId: string, mySignPk: Uint8Array, chain: SignedRoot[]): Uint8Array {
  if (!eq(pinned, ZERO_HASH)) return pinned;
  const first = chain[0];
  if (!first) throw new ChainError("no genesis yet");
  let r: RootStatement;
  try {
    r = decodeRoot(first.statement);
  } catch {
    throw new ChainError("genesis is malformed");
  }
  const me = r.owners.find((o) => o.userId === myId);
  if (r.seq !== 1 || !me || !eq(me.signPk, mySignPk) || !signedBy(first.statement, first.signatures[myId], mySignPk)) {
    throw new ChainError("genesis was not signed by me");
  }
  return hash32(first.statement);
}
