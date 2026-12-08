// Small HTML helpers, ported from the prototype. Every value that comes from
// data goes through esc(); templates never interpolate raw strings.
import { P } from "./icons";

export const esc = (s: unknown): string =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Marks a string as already-safe HTML (built from esc'd parts). */
export type Html = string;

export const ic = (n: string, c = ""): Html => `<svg class="i ${c}" viewBox="0 0 24 24" aria-hidden="true">${P[n] ?? ""}</svg>`;

export const bdg = (t: string, k = "ou", i?: string): Html => `<span class="bdg ${k}">${i ? ic(i) : ""}${esc(t)}</span>`;

export const rb = (r: string): Html =>
  r === "owner" ? '<span class="rb ow">Owner</span>' : r === "admin" ? '<span class="rb ad">Admin</span>' : '<span class="rb me">Member</span>';

export const ini = (n: string): string =>
  n.split(/[\s.@_-]+/).filter(Boolean).map((w) => w[0]).slice(0, 2).join("").toUpperCase();

export const av = (n: string, size?: 48 | 56 | 64): Html => `<span class="av${size ? " av" + size : ""}" aria-hidden="true">${esc(ini(n))}</span>`;

export const $ = <T extends Element = HTMLElement>(s: string, r: ParentNode = document): T | null => r.querySelector<T>(s);

export const fieldErr = (id: string, msg?: string | null): Html => (msg ? `<p class="help e" id="${esc(id)}-e">${ic("x", "s16")}${esc(msg)}</p>` : "");

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** Times in the design's style: "Today 10:12", "Yesterday", "3 Dec", "2 Feb 2026". */
export function when(unix: number, now = Date.now()): string {
  if (!unix) return "Never";
  const d = new Date(unix * 1000);
  const n = new Date(now);
  const hm = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  const day = (x: Date) => Math.floor(new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime() / 864e5);
  const diff = day(n) - day(d);
  if (diff === 0) return `Today ${hm}`;
  if (diff === 1) return "Yesterday";
  if (d.getFullYear() === n.getFullYear()) return `${d.getDate()} ${MONTHS[d.getMonth()]}`;
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

export function ago(unix: number, now = Date.now()): string {
  if (!unix) return "Never";
  const s = Math.max(0, Math.floor(now / 1000 - unix));
  if (s < 90) return "Now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return when(unix, now);
}

export const fmtTime = (unix: number): string => {
  const d = new Date(unix * 1000);
  return `${String(d.getDate()).padStart(2, "0")} ${MONTHS[d.getMonth()]} ${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
};

/** Colours a password by character class, as the design does. */
export const pwChars = (pw: string): Html =>
  [...pw].map((c) => `<span class="${/[0-9]/.test(c) ? "chd" : /[A-Za-z]/.test(c) ? "chl" : "chs"}">${esc(c)}</span>`).join("");

/** Five-segment strength meter. */
export const meter = (bits: number): Html => {
  const f = Math.max(1, Math.min(5, Math.ceil(bits / 26)));
  return `<div class="meter" aria-hidden="true">${[0, 1, 2, 3, 4].map((i) => `<i class="${i < f ? (bits < 50 ? "r" : "f") : ""}"></i>`).join("")}</div>`;
};
