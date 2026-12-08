// Shared UI pieces from the design: toasts, clipboard, dialogs, the passkey
// modal, confirm-by-typing, progress dialog and list states.
import { ApiError } from "../api";
import { C } from "../copy";
import { $, esc, ic, type Html } from "./dom";

// ---------------- toasts ----------------
export function toast(msg: string, icon = "check", ms = 4000): HTMLElement {
  const el = document.createElement("div");
  el.className = "toast";
  el.setAttribute("role", "status");
  el.innerHTML = ic(icon) + `<span class="grow">${esc(msg)}</span>`;
  $("#toasts")!.append(el);
  setTimeout(() => el.remove(), ms);
  return el;
}

export function errorToast(e: unknown): void {
  toast(errorText(e), "alert", 6000);
}

/** Generic, copy-deck style messages for API errors. */
export function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    const m: Record<string, string> = {
      offline: C.err.load,
      passkey_not_accepted: C.err.passkey,
      rate_limited: "Too many attempts. Wait a few minutes and try again.",
      lockdown: "SteelPass is in emergency lockdown.",
      folder_duplicate: C.err.folderDup,
      folder_name: C.err.folderName,
      passkey_minimum: C.err.pkMin,
      email_duplicate: C.err.emailDup,
      rotation_pending: "This folder is waiting for a key rotation. Open folder settings to finish it.",
      conflict: "Someone changed this meanwhile. Reload and try again.",
      directory_unsigned: "This person's keys aren't verified by an Owner yet.",
      forbidden: "You don't have permission to do that.",
      admin_only: "This is the admin console. Your account doesn't have admin access; sign in to your vault instead.",
      not_found: "That item no longer exists.",
    };
    return m[e.code] ?? `Couldn't do that (${e.code}). Nothing was changed.`;
  }
  if (e instanceof Error && /cancel|NotAllowed|abort/i.test(e.name + e.message)) return C.err.passkey;
  return "Something went wrong. Nothing was changed.";
}

// ---------------- clipboard ----------------
let clipTimer: number | null = null;

/** Copies text. Passwords show a countdown and are cleared after the policy time. */
export async function copyText(text: string, kind: "pw" | "user" | "link" | "" , clearSeconds = 30): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast("Couldn't copy. Your browser blocked clipboard access.", "alert");
    return;
  }
  if (kind !== "pw") {
    toast(kind === "user" ? C.toast.copiedUser : kind === "link" ? C.toast.linkCopied : C.toast.copied, "copy");
    return;
  }
  if (clipTimer !== null) clearInterval(clipTimer);
  document.querySelectorAll("#toasts [data-clip]").forEach((e) => e.remove());
  const el = toast(`Password copied. Clipboard clears in ${clearSeconds} seconds.`, "copy", (clearSeconds + 1) * 1000);
  el.dataset.clip = "1";
  let n = clearSeconds;
  const span = el.querySelector("span")!;
  clipTimer = window.setInterval(() => {
    n--;
    span.textContent = `Password copied. Clipboard clears in ${n} seconds.`;
    if (n <= 0) void clearClipboard(true);
  }, 1000);
}

/** Clears the clipboard if we put a password there. Called on lock too. */
export async function clearClipboard(announce = false): Promise<boolean> {
  if (clipTimer === null) return false;
  clearInterval(clipTimer);
  clipTimer = null;
  document.querySelectorAll("#toasts [data-clip]").forEach((e) => e.remove());
  try {
    await navigator.clipboard.writeText("");
  } catch {
    // the tab may not have focus; nothing else we can do
  }
  if (announce) toast(C.toast.cleared, "trash");
  return true;
}

// ---------------- dialogs ----------------
export interface Modal {
  t: string;
  locked?: boolean;
  [k: string]: unknown;
}

type Renderer = (m: Modal) => Html;
export const M: Record<string, Renderer> = {};
export let modal: Modal | null = null;
let returnFocus: HTMLElement | null = null;

export function openM(m: Modal): void {
  if (!modal) returnFocus = document.activeElement as HTMLElement | null;
  modal = m;
  renderModal();
}

export function closeM(): void {
  modal = null;
  renderModal();
  returnFocus?.focus?.();
}

export function renderModal(): void {
  const el = $("#modal")!;
  if (!modal) {
    el.className = "";
    el.innerHTML = "";
    return;
  }
  el.className = "on";
  el.innerHTML = M[modal.t]!(modal);
  const f = el.querySelector<HTMLElement>("[autofocus]") ?? el.querySelector<HTMLElement>("input,button,select,textarea,a[href]");
  f?.focus();
}

export function initModalKeys(): void {
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && modal && !modal.locked) closeM();
    if (e.key === "Tab" && modal) {
      const f = [...$("#modal")!.querySelectorAll<HTMLElement>("button:not([disabled]),input,select,textarea,a[href]")];
      if (!f.length) return;
      const a = f[0]!, z = f[f.length - 1]!;
      if (e.shiftKey && document.activeElement === a) {
        e.preventDefault();
        z.focus();
      } else if (!e.shiftKey && document.activeElement === z) {
        e.preventDefault();
        a.focus();
      }
    }
  });
  $("#modal")!.addEventListener("mousedown", (e) => {
    if ((e.target as HTMLElement).id === "modal" && modal && !modal.locked) closeM();
  });
}

// ---------------- passkey modal ----------------
type PkState = "idle" | "wait" | "ok" | "err";

/** Every sensitive action calls needPasskey(action, detail, run). run does the WebAuthn ceremony and the request. */
export function needPasskey(action: string, detail: string, run: () => Promise<void>): void {
  openM({ t: "pk", action, detail, run, st: "idle" as PkState });
}

M.pk = (m) => `<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="pkt">
 <div class="row gap14 ai-start"><span class="iconbox48">${ic("key", "s24")}</span><div class="col gap4"><h2 id="pkt" class="t20 b">Confirm with your passkey</h2><p class="t12 mu">Sensitive actions need a fresh passkey check, even while you're signed in.</p></div></div>
 <div class="col boxsurf"><span class="t12 mu">You are about to</span><span class="b">${esc(m.action)}</span>${m.detail ? `<span class="t12 mono mu">${esc(m.detail)}</span>` : ""}</div>
 ${m.st === "wait" ? `<div class="row" role="status">${ic("clock")}Touch your security key or use your device passkey…</div>` : ""}
 ${m.st === "err" ? `<div class="row alertbox" role="alert">${ic("alert", "red")}<span><span class="b">${esc((m.err as string) ?? "Passkey not accepted.")}</span> <span class="mu">Try again or use a different key.</span></span></div>` : ""}
 ${m.st === "ok" ? `<div class="row b" role="status">${ic("check")}Passkey verified</div>` : ""}
 <div class="row wrap jc-end gap12"><button class="btn bs" data-a="close" ${m.st === "wait" ? "disabled" : ""}>${C.btn.cancel}</button><button class="btn bp" data-a="pkGo" ${m.st === "wait" ? "disabled" : ""} autofocus>${ic("key")}${C.btn.usePasskey}</button></div></div>`;

export async function pkGo(): Promise<void> {
  const m = modal;
  if (!m || m.t !== "pk") return;
  m.st = "wait";
  m.locked = true;
  renderModal();
  try {
    await (m.run as () => Promise<void>)();
    if (modal !== m) return;
    m.st = "ok";
    renderModal();
    setTimeout(() => {
      if (modal === m) closeM();
    }, 450);
  } catch (e) {
    if (modal !== m) return;
    m.st = "err";
    m.locked = false;
    m.err = e instanceof ApiError && e.code !== "passkey_not_accepted" ? errorText(e) : "Passkey not accepted.";
    renderModal();
  }
}

// ---------------- confirm by typing ----------------
export interface ConfirmOpts {
  title: string;
  body: Html;
  phrase: string;
  cta: string;
  icon?: string;
  passkey?: boolean;
  detail?: string;
  then: () => Promise<void> | void;
}

export function confirmType(o: ConfirmOpts): void {
  openM({ t: "type", ...o });
}

M.type = (m) => `<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="ctt">
 <div class="row gap12">${ic((m.icon as string) || "alert", "red s24")}<h2 id="ctt" class="t20 b">${esc(m.title)}</h2></div>
 <p class="mu">${m.body as string}</p>
 <div><label class="lbl" for="ctin">Type <span class="mono">${esc(m.phrase)}</span> to confirm</label><input id="ctin" class="inp mono" autocomplete="off" data-i="ctype" autofocus><p class="help e" id="cterr" hidden>${ic("x", "s16")}${C.err.phrase}</p></div>
 <div class="row wrap jc-end gap12"><button class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bd" id="ctgo" data-a="ctGo" disabled>${ic((m.icon as string) || "trash")}${esc(m.cta)}</button></div>
 ${m.passkey ? `<p class="t12 mu row">${ic("key", "s16")}Your passkey is asked next.</p>` : ""}</div>`;

export function ctypeInput(t: HTMLInputElement): void {
  const m = modal!;
  const ok = t.value === m.phrase;
  const bad = t.value.length > 0 && !(m.phrase as string).startsWith(t.value);
  $<HTMLButtonElement>("#ctgo")!.disabled = !ok;
  t.classList.toggle("ok", ok);
  t.classList.toggle("err", bad);
  $("#cterr")!.hidden = !bad;
}

export async function ctGo(): Promise<void> {
  const m = modal as unknown as ConfirmOpts & Modal;
  closeM();
  if (m.passkey) needPasskey(m.cta, m.detail ?? "", async () => void (await m.then()));
  else {
    try {
      await m.then();
    } catch (e) {
      errorToast(e);
    }
  }
}

// ---------------- progress dialog ----------------
export function progress(title: string, sub: string, steps: string[]): { step: (i: number) => void; done: () => void; fail: (e: unknown) => void } {
  const m: Modal = { t: "rot", title, sub, steps, i: 0, locked: true, done: false };
  openM(m);
  return {
    step: (i) => {
      m.i = i;
      if (modal === m) renderModal();
    },
    done: () => {
      m.i = steps.length - 1;
      m.done = true;
      m.locked = false;
      if (modal === m) renderModal();
    },
    fail: (e) => {
      m.locked = false;
      if (modal === m) closeM();
      errorToast(e);
    },
  };
}

M.rot = (m) => {
  const steps = m.steps as string[];
  const z = steps.length - 1;
  const i = m.i as number;
  const done = m.done as boolean;
  return `<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="rott" aria-busy="${!done}"><h2 id="rott" class="t20 b">${done ? "Finished" : esc(m.title)}</h2><p class="mu">${esc(m.sub)}</p>
 <ol class="list">${steps.map((s, k) => {
   const ok = k < i || done, cur = k === i && !done;
   return `<li class="row ai-center${k > i ? " dim" : ""}"><span class="av av24 ${ok ? "inv" : cur ? "cur" : "dash"}">${ok ? ic("check", "s16") : ""}</span><span class="${cur ? "b" : ""}">${esc(s)}</span></li>`;
 }).join("")}</ol>
 <progress class="prog" max="${z}" value="${Math.min(i, z)}"></progress>
 ${done ? `<button class="btn bp" data-a="close" autofocus>${C.btn.done}</button>` : '<p class="t12 mu">Keep this window open. Other members keep working.</p>'}</div>`;
};

M.info = (m) => `<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="inft"><div class="row gap12">${ic((m.icon as string) || "info", "s24")}<h2 id="inft" class="t20 b">${esc(m.title)}</h2></div><p class="mu">${m.body as string}</p><div class="row jc-end"><button class="btn bp" data-a="close" autofocus>OK</button></div></div>`;

// ---------------- list states ----------------
export type ListState = "loading" | "error" | "empty" | "populated";

const EMPTY_CTA: Record<string, [string, string, string?]> = {
  vault: ["/vault/new", C.btn.addFirst],
  folders: ["", C.btn.newFolder, "newFolder"],
  passkeys: ["", C.btn.addPasskey, "addPk"],
};

export function listState(key: keyof typeof C.empty, state: ListState, populated: () => Html): Html {
  if (state === "populated") return populated();
  if (state === "loading")
    return `<div class="card skel" aria-busy="true" aria-label="Loading">${[30, 22, 36, 26, 32, 20].map((w) => `<div class="row skrow"><div class="sk skav"></div><div class="sk w${w}"></div><div class="sk w14 ml-auto"></div></div>`).join("")}</div>`;
  if (state === "error")
    return `<div class="card pad col gap12 errcard" role="alert"><div class="row gap12">${ic("alert", "red s24")}<h2 class="t16 b">Couldn't load this list</h2></div><p class="mu">${C.err.load}</p><div class="row wrap gap12"><button class="btn bs" data-a="retry">${ic("refresh")}${C.btn.retry}</button></div></div>`;
  const e = C.empty[key] ?? ["Nothing here", ""];
  const cta = EMPTY_CTA[key];
  return `<div class="card emptycard"><span class="iconbox64">${ic(key === "vault" ? "lock" : "list", "s32")}</span><h2 class="t20 b">${esc(e[0])}</h2><p class="mu mw440">${esc(e[1])}</p>${cta ? (cta[0] ? `<a class="btn bp" href="${cta[0]}">${ic("plus")}${cta[1]}</a>` : `<button class="btn bp" data-a="${cta[2]}">${ic("plus")}${cta[1]}</button>`) : ""}</div>`;
}
