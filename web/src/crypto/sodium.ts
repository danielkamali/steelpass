// The only door to libsodium. Call initSodium() once at start-up; after that
// s() is synchronous. Nothing in SteelPass uses any other crypto library.
import sodiumModule from "libsodium-wrappers-sumo";

export type Sodium = typeof sodiumModule;

let lib: Sodium | null = null;

export async function initSodium(): Promise<Sodium> {
  await sodiumModule.ready;
  lib = sodiumModule;
  return lib;
}

export function s(): Sodium {
  if (lib === null) throw new Error("libsodium is not initialised");
  return lib;
}

/** Wipes byte buffers in place. Strings can't be wiped; see docs/decisions.md. */
export function wipe(...bufs: (Uint8Array | null | undefined)[]): void {
  for (const b of bufs) if (b) s().memzero(b);
}

/** Generic failure: never say which check failed. */
export class CryptoError extends Error {
  constructor() {
    super("decryption or verification failed");
    this.name = "CryptoError";
  }
}
