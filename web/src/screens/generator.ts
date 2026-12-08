// Generator page and the popover inside the entry form. The value lives only
// in this module and is dropped on lock (no "Recent" list: decision A12).
import { A, I, pageHead, render, route } from "../app";
import { C } from "../copy";
import { passphrase, passphraseEntropy, randomEntropy, randomPassword, strengthLabel, type PassphraseOptions, type RandomOptions } from "../generator/generate";
import { $, ic, meter, pwChars } from "../ui/dom";
import { copyText, toast } from "../ui/ui";
import { vault } from "../vault";

interface Gen {
  tab: "random" | "phrase";
  r: RandomOptions;
  p: PassphraseOptions;
  pw: string;
  bits: number;
}

const fresh = (): Gen => ({
  tab: "random",
  r: { length: 20, lower: true, upper: true, digits: true, symbols: true, noLookAlikes: true },
  p: { words: 5, separator: "-", capitalize: true, trailingDigit: false },
  pw: "",
  bits: 0,
});

let g = fresh();
export const genState = (): Gen => g;

export function wipeGenerator(): void {
  g = fresh();
}

export function newPassword(): void {
  if (g.tab === "random") {
    g.pw = randomPassword(g.r);
    g.bits = Math.round(randomEntropy(g.r));
  } else {
    g.pw = passphrase(g.p);
    g.bits = Math.round(passphraseEntropy(g.p));
  }
}

const genOut = () => `<div class="genbox"><p class="mono genpw" aria-live="polite">${pwChars(g.pw)}</p></div>
 <div class="row sp wrap t12 mu gap12"><span class="row gap12"><span><span class="mono b c-text">Aa</span> letters</span><span><span class="mono b c-red">09</span> digits</span><span><span class="mono b">#-</span> symbols</span></span><span class="mono">${g.pw.length} characters</span></div>
 <div class="col gap8"><div class="row sp"><span class="b">Entropy</span><span class="row mono">${g.bits < 50 ? ic("alert", "s16 red") : ""}${g.bits} bits · <span class="b">${strengthLabel(g.bits)}</span></span></div>${meter(g.bits)}</div>`;

type RKey = "lower" | "upper" | "digits" | "symbols" | "noLookAlikes";
const tgl = (k: RKey | "capitalize", label: string, ex?: string) => {
  const on = k === "capitalize" ? g.p.capitalize : g.r[k];
  return `<div class="tgw"><span class="col"><span>${label}</span>${ex ? `<span class="t12 mu mono">${ex}</span>` : ""}</span><span class="row"><span class="t12 ${on ? "b" : "mu"}">${on ? "On" : "Off"}</span><button type="button" id="tg-${k}" class="tg" role="switch" aria-checked="${on}" aria-label="${label}" data-a="genTg" data-x="${k}"></button></span></div>`;
};

export const genPanel = (pop: boolean): string => {
  if (!g.pw) newPassword();
  return `<div class="col gap18" id="genpanel"><div class="tabs row" role="tablist" aria-label="Generator type">${([["random", "Random"], ["phrase", "Passphrase"]] as const)
    .map(([k, l]) => `<button type="button" role="tab" id="gtab-${k}" aria-selected="${g.tab === k}" data-a="genTab" data-x="${k}" class="btn tab${g.tab === k ? " on" : ""}">${l}</button>`).join("")}</div>
 <div id="genout" class="col gap12">${genOut()}</div>
 <div class="row wrap gap12"><button type="button" class="btn bs" data-a="genRegen">${ic("refresh")}${C.btn.regen}</button><button type="button" class="btn ${pop ? "bs" : "bp"}" data-a="genCopy">${ic("copy")}${C.btn.copy}</button>${pop ? `<button type="button" class="btn bp grow" data-a="genUse">${C.btn.usePw}</button>` : `<a class="btn bg" href="/vault/new">Save to a new password</a>`}</div>
 <hr class="hr">
 ${g.tab === "random"
    ? `<div><div class="row sp"><label class="b" for="glen">Length</label><span class="mono b t16" id="glenv">${g.r.length}</span></div><input id="glen" type="range" class="rng" min="8" max="128" value="${g.r.length}" data-i="genLen" aria-valuetext="${g.r.length} characters"><div class="row sp t12 mu mono"><span>8</span><span>128</span></div></div>
  <div class="g2 gtoggles">${tgl("lower", "Lowercase", "a–z")}${tgl("upper", "Uppercase", "A–Z")}${tgl("digits", "Digits", "0–9")}${tgl("symbols", "Symbols", "!@#$%^&amp;*")}${tgl("noLookAlikes", "Exclude look-alikes", "I l 1 O 0 o")}</div>`
    : `<div><div class="row sp"><label class="b" for="gwords">Words</label><span class="mono b t16" id="gwv">${g.p.words}</span></div><input id="gwords" type="range" class="rng" min="4" max="10" value="${g.p.words}" data-i="genWords" aria-valuetext="${g.p.words} words"><div class="row sp t12 mu mono"><span>4</span><span>10</span></div></div>
  <div class="g2 gphrase"><div><label class="lbl" for="gsep">Separator</label><select id="gsep" class="inp mono" data-c="genSep">${([["-", "Hyphen  -"], [".", "Dot  ."], ["_", "Underscore  _"], [" ", "Space"]] as const).map(([v, l]) => `<option value="${v}" ${g.p.separator === v ? "selected" : ""}>${l}</option>`).join("")}</select></div>${tgl("capitalize", "Capitalize words")}</div>
  <p class="t12 mu">Words come from the 7,776-word EFF list, 12.9 bits per word.</p>`}
 </div>`;
};

route("/generator", {
  area: "member", name: "Password generator", needs: "unlocked",
  view: () =>
    pageHead("Password generator", "Made on this device with the browser's secure random source. Nothing is sent or saved unless you save it.") +
    `<div class="row wrap gap24 ai-start"><section class="card pad genmain">${genPanel(false)}</section>
 <aside class="col gap16 genside"><div class="note">${ic("info")}<p class="t12">Aim for 80 bits or more for shared accounts and 110 or more for admin and root accounts.</p></div></aside></div>`,
});

const refresh = () => {
  newPassword();
  const o = $("#genout");
  if (o) o.innerHTML = genOut();
};

A.genTab = (t) => {
  g.tab = t.dataset.x as Gen["tab"];
  newPassword();
  render();
};
A.genTg = (t) => {
  const k = t.dataset.x as RKey | "capitalize";
  if (k === "capitalize") g.p.capitalize = !g.p.capitalize;
  else {
    g.r[k] = !g.r[k];
    if (!g.r.lower && !g.r.upper && !g.r.digits && !g.r.symbols) {
      g.r[k] = true;
      toast("Keep at least one character type on.", "info");
      return;
    }
  }
  newPassword();
  render();
};
I.genLen = (t) => {
  g.r.length = +t.value;
  $("#glenv")!.textContent = t.value;
  t.setAttribute("aria-valuetext", `${t.value} characters`);
  refresh();
};
I.genWords = (t) => {
  g.p.words = +t.value;
  $("#gwv")!.textContent = t.value;
  refresh();
};
I.genSep = (t) => {
  g.p.separator = t.value as PassphraseOptions["separator"];
  refresh();
};
A.genRegen = () => refresh();
A.genCopy = () => copyText(g.pw, "pw", vault.me?.policy.clipboardSeconds ?? 30);
