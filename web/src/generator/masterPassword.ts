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

/** Returns why a password is too guessable, or null if no obvious pattern is found. */
export function obviousPattern(pw: string, extraWords: string[] = []): string | null {
  const p = pw.toLowerCase();
  if (/(.)\1{3,}/.test(p)) return "repeated characters";
  for (const row of ROWS) {
    for (const r of [row, [...row].reverse().join("")]) {
      for (let i = 0; i + 4 <= r.length; i++) if (p.includes(r.slice(i, i + 4))) return "keyboard or alphabet run";
    }
  }
  for (const w of [...WORDS, ...extraWords.map((x) => x.toLowerCase()).filter((x) => x.length >= 4)]) {
    if (p.includes(w)) return "common word or organization name";
  }
  if (new Set(p).size < 6) return "too few different characters";
  return null;
}

export type MasterPasswordProblem = "mpShort" | "mpWeak" | null;

/** Maps to the copy deck's error keys. extraWords: org name, email parts. */
export function checkMasterPassword(pw: string, extraWords: string[] = []): MasterPasswordProblem {
  if ([...pw].length < 14) return "mpShort";
  if (estimateBits(pw) < 80 || obviousPattern(pw, extraWords) !== null) return "mpWeak";
  return null;
}
