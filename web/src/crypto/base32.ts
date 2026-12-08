// RFC 4648 base32 without padding (same as Go's base32.StdEncoding.WithPadding(NoPadding))
// and Crockford base32 for recovery codes, which people type by hand.

const RFC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function encode(b: Uint8Array, alphabet: string): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of b) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

function decode(s: string, alphabet: string): Uint8Array {
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const c of s) {
    const v = alphabet.indexOf(c);
    if (v < 0) throw new Error("invalid base32");
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  if (bits >= 5 || (value & ((1 << bits) - 1)) !== 0) throw new Error("invalid base32");
  return Uint8Array.from(out);
}

export const b32encode = (b: Uint8Array): string => encode(b, RFC);
export const b32decode = (s: string): Uint8Array => decode(s.toUpperCase(), RFC);

export const crockfordEncode = (b: Uint8Array): string => encode(b, CROCKFORD);

/** Accepts lower case, spaces and dashes, and the usual look-alikes (O→0, I/L→1). */
export function crockfordDecode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  return decode(clean, CROCKFORD);
}
