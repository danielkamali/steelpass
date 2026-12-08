// Master password rule (decision A16): at least 14 characters and 80 bits by
// the design's character-class estimate, plus a small blocklist of obvious
// patterns that estimate overrates. This is deliberately rough; it is not a
// guessability model like zxcvbn (not allowed: too heavy).

/** The design's estimate: length × log2(size of the character classes used). */
export function estimateBits(pw: string): number {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 20;
  return Math.round([...pw].length * Math.log2(pool || 1));
}

const ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz"];
const WORDS = ["password", "passw0rd", "steelpass", "letmein", "welcome", "qwerty", "admin", "iloveyou", "monkey", "dragon"];

/** Why a password is too guessable despite its estimate. */
export type Pattern = "mpRepeat" | "mpRun" | "mpCommon" | "mpPersonal" | "mpFew";

/**
 * Returns why a password is too guessable, or null if no obvious pattern is
 * found. extraWords: the organization name and the parts of the person's
 * email, which an attacker would try first.
 */
export function obviousPattern(pw: string, extraWords: string[] = []): Pattern | null {
  const p = pw.toLowerCase();
  if (/(.)\1{3,}/.test(p)) return "mpRepeat";
  for (const row of ROWS) {
    for (const r of [row, [...row].reverse().join("")]) {
      for (let i = 0; i + 4 <= r.length; i++) if (p.includes(r.slice(i, i + 4))) return "mpRun";
    }
  }
  for (const w of extraWords.map((x) => x.toLowerCase()).filter((x) => x.length >= 4)) {
    if (p.includes(w)) return "mpPersonal";
  }
  for (const w of WORDS) if (p.includes(w)) return "mpCommon";
  if (new Set(p).size < 6) return "mpFew";
  return null;
}

export type MasterPasswordProblem = "mpShort" | "mpWeak" | Pattern | null;

/**
 * Maps to the copy deck's error keys. A specific pattern wins over the
 * generic "under 80 bits", so the message says what to change.
 */
export function checkMasterPassword(pw: string, extraWords: string[] = []): MasterPasswordProblem {
  if ([...pw].length < 14) return "mpShort";
  return obviousPattern(pw, extraWords) ?? (estimateBits(pw) < 80 ? "mpWeak" : null);
}

/**
 * What the strength meter shows. A password the rule refuses never shows as
 * strong: its bits are capped and the label says why it fails.
 */
export function meterReading(pw: string, extraWords: string[] = []): { bits: number; guessable: boolean } {
  const bits = estimateBits(pw);
  const guessable = pw.length > 0 && obviousPattern(pw, extraWords) !== null;
  return { bits: guessable ? Math.min(bits, 20) : bits, guessable };
}
