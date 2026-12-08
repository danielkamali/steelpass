// App shell: router, guards, layout and event delegation. Screens register
// routes with route() and actions with A/I/F, as in the prototype.
import { ApiError, setUnauthorizedHandler } from "./api";
import { C } from "./copy";
import { $, esc, ic, rb, type Html } from "./ui/dom";
import { clearClipboard, closeM, ctGo, ctypeInput, errorToast, initModalKeys, modal, pkGo, renderModal, toast } from "./ui/ui";
import { vault } from "./vault";

export type Area = "auth" | "member" | "admin" | "owner" | "doc";
export interface Route {
  path: string;
  area: Area;
  name: string;
  needs: "none" | "session" | "unlocked";
  view: (id?: string) => Html;
  after?: (id?: string) => void;
}

const R: Route[] = [];
export const route = (path: string, r: Omit<Route, "path">): void => {
  R.push({ path, ...r });
};

export const A: Record<string, (t: HTMLElement, e: Event) => void | Promise<void>> = {};
export const I: Record<string, (t: HTMLInputElement, e: Event) => void> = {};
export const F: Record<string, (f: HTMLFormElement, e: Event) => void | Promise<void>> = {};

/** UI state that isn't vault data. Cleared on lock. */
export const S = {
  theme: "light" as "light" | "dark",
  autoLocked: false,
  dirty: false,
  q: "",
  chip: "all",
  revealed: new Map<string, string>(),
  cur: null as { r: Route; id?: string | undefined } | null,
  screen: {} as Record<string, any>, // eslint-disable-line @typescript-eslint/no-explicit-any
  data: {} as Record<string, unknown>, // loader cache, cleared on every navigation
};

/** The home page for this origin: management or vault. */
export const home = (): string => (vault.me?.listener === "mgmt" ? "/admin" : "/vault");

/** Where to go after unlocking: the page that sent you to /unlock, else home. */
let returnTo: string | null = null;
export function afterUnlock(): string {
  const p = returnTo ?? home();
  returnTo = null;
  return p;
}

/**
 * Loads JSON for a screen once per visit. Returns the list state the design
 * shows (loading, error, populated) and the data when it is there.
 */
export function load<T>(key: string, url: string): { st: "loading" | "error" | "populated"; d: T } {
  const v = S.data[key];
  if (v === undefined) {
    S.data[key] = "loading";
    import("./api").then((m) => m.get<T>(url)).then((d) => {
      S.data[key] = d;
      render();
    }).catch(() => {
      S.data[key] = "error";
      render();
    });
    return { st: "loading", d: undefined as T };
  }
  if (v === "loading" || v === "error") return { st: v, d: undefined as T };
  return { st: "populated", d: v as T };
}

export function reload(...keys: string[]): void {
  for (const k of keys) delete S.data[k];
  render();
}

function match(path: string): { r: Route; id?: string | undefined } {
  const parts = path.replace(/\/+$/, "").split("/").slice(1);
  for (const r of [...R.filter((x) => !x.path.includes(":")), ...R.filter((x) => x.path.includes(":"))]) {
    const rp = r.path.split("/").slice(1);
    if (rp.length !== parts.length) continue;
    let id: string | undefined;
    if (rp.every((seg, i) => (seg.startsWith(":") ? ((id = parts[i]), /^[0-9a-f]{32}$/.test(parts[i]!)) : seg === parts[i]))) return { r, id };
  }
  return { r: R.find((x) => x.path === "/404")! };
}

export function go(path: string, replace = false): void {
  if (S.dirty && !replace && path !== location.pathname) {
    S.screen.leaveTo = path;
    import("./screens/entries").then((m) => m.askLeave(path));
    return;
  }
  if (path !== location.pathname) history[replace ? "replaceState" : "pushState"](null, "", path);
  else if (!replace) S.data = {}; // following a link to the page you're on refreshes it
  render();
}

// ---------------- layout ----------------
const memberNav = (cur: string): Html => {
  const mine = [...vault.folders.values()].sort((a, b) => a.name.localeCompare(b.name));
  const shared = mine.filter((f) => f.ownerId !== vault.me?.user.id).length;
  const items: [string, string, string, (number | undefined)?][] = [
    ["/vault", "lock", "All passwords", vault.entries.size],
    ["/generator", "refresh", "Generator"],
    ["/folders", "folder", "Folders"],
    ["/shared", "share", "Shared with me", shared || undefined],
    ["/activity", "list", "My activity"],
    ["/security", "shield", "Security"],
  ];
  return (
    items.map(([p, i, l, c]) => `<a class="nv" href="${p}" ${cur.startsWith(p) ? 'aria-current="page"' : ""}>${ic(i)}${l}${c ? `<span class="ct">${c}</span>` : ""}</a>`).join("") +
    `<div class="navh hide-s">Folders</div>` +
    mine.map((f) => `<a class="nv hide-s" href="/vault" data-a="chip" data-x="${f.id}">${ic("folder")}${esc(f.name)}<span class="ct">${vault.folderEntries(f.id).length}</span></a>`).join("") +
    `<div class="grow"></div><button class="nv nvbtn" data-a="lockNow">${ic("lock")}${C.btn.lockNow}</button><button class="nv hide-s nvbtn" data-a="signout">${ic("logout")}${C.btn.signout}</button>`
  );
};

/** Filled in by the management screens (phase 5b). */
export const navFor: Partial<Record<Area, (cur: string) => Html>> = { member: memberNav };

const topBar = (area: Area): Html => {
  const mg = area === "admin" || area === "owner";
  const me = vault.me;
  const role = me?.user.role ?? "member";
  const name = me?.user.name || me?.user.email || "";
  const mgmtHref = me ? `${me.mgmtOrigin}/admin` : "#";
  const memberHref = me ? `${me.publicOrigin}/vault` : "/vault";
  return `<header class="top${mg ? " mg" : ""}">
  <a class="wm" href="/vault" aria-label="SteelPass home"><span class="mark"></span><span class="hide-s">SteelPass</span></a>
  ${mg ? `<span class="mgm">MANAGEMENT</span>${rb(role)}` : ""}
  <span class="grow"></span>
  ${adminSwitch(role, mg, memberHref, mgmtHref)}
  <button class="btn ib" data-a="theme" aria-label="${S.theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}">${ic(S.theme === "dark" ? "sun" : "moon")}</button>
  <span class="av hide-s avtop" title="${esc(name)}">${esc(initials(name))}</span></header>`;
};

/**
 * Members see no admin side at all (D47). Admins and Owners get "Open admin
 * console" in the member area and "My vault" in the console.
 */
const adminSwitch = (role: string, mg: boolean, memberHref: string, mgmtHref: string): Html => {
  if (role === "member") return "";
  return mg
    ? `<a class="btn bs" href="${memberHref}">${ic("lock", "s16")}<span class="hide-s">My vault</span></a>`
    : `<a class="btn bs" href="${mgmtHref}">${ic("shield", "s16")}<span class="hide-s">${C.btn.adminConsole}</span></a>`;
};

const initials = (n: string) => n.split(/[\s.@]+/).filter(Boolean).map((w) => w[0]).slice(0, 2).join("").toUpperCase();

/** Recovery notice and scheduled shutdown, shown to admins and owners (and the shutdown to everyone). */
const noticeBars = (): Html => {
  const me = vault.me;
  if (!me) return "";
  let h = "";
  if (me.recovery && me.user.role !== "member") {
    const until = new Date(me.recovery.noticeUntil * 1000).toTimeString().slice(0, 5);
    h += `<div class="lockbar" role="alert">${ic("split", "s32 red")}<div class="col grow mw240"><span class="b">Owner recovery was started</span><span class="t12 c-a3">Reason: ${esc(me.recovery.reason)}. Shares can be used after ${esc(until)}. If nobody you trust started it, cancel it now.</span></div><button class="btn bp" data-a="cancelRecovery">${ic("x")}Cancel recovery</button></div>`;
  }
  if (me.decommissionAt) {
    const d = new Date(me.decommissionAt * 1000).toDateString();
    h += `<div class="lockbar" role="alert">${ic("trash", "s32 red")}<div class="col grow mw240"><span class="b">This SteelPass shuts down on ${esc(d)}</span><span class="t12 c-a3">After that nobody can sign in and every vault, folder and backup is destroyed. Copy anything you need before then.</span></div>${me.user.role === "owner" ? `<a class="btn bp" href="${me.mgmtOrigin}/owner/danger">Review</a>` : ""}</div>`;
  }
  return h;
};

export const lockBar = (): Html => noticeBars() + lockdownBar();

const lockdownBar = (): Html => {
  const ld = vault.me?.lockdown;
  if (!ld?.active) return "";
  const at = ld.startedAt ? new Date(ld.startedAt * 1000) : null;
  const t = at ? `${String(at.getHours()).padStart(2, "0")}:${String(at.getMinutes()).padStart(2, "0")}` : "";
  return `<div class="lockbar" role="alert">${ic("stop", "s32 red")}<div class="col grow mw240"><span class="b">Emergency lockdown is on</span><span class="t12 c-a3">Started ${esc(t)} by ${esc(vault.name(ld.startedBy ?? ""))}. All sessions were revoked and sign-ins are blocked except for Owners.</span></div>${vault.me?.user.role === "owner" ? `<a class="btn bp" href="${vault.me.mgmtOrigin}/owner/lockdown">${ic("unlock")}${C.btn.lift}</a>` : '<span class="t12 c-a3">Only an Owner can lift it.</span>'}</div>`;
};

const secBar = (): Html => `<div class="secbar">${ic("eyeoff")}<p class="grow"><span class="b">Management tools only. Secrets cannot be viewed here.</span> <span class="mu">Passwords are end-to-end encrypted to each member's own keys.</span></p></div>`;

export const pageHead = (title: string, sub = "", right = "", path?: string): Html =>
  `<div class="ph"><div class="col gap4"><h1 class="t28 b" tabindex="-1" id="pgh">${esc(title)}</h1>${sub ? `<p class="mu">${sub}</p>` : ""}<span class="route">${esc(path ?? S.cur?.r.path ?? "")}</span></div><div class="row wrap gap12">${right}</div></div>`;

export const authFrame = (inner: Html): Html =>
  `<div class="full"><header class="row sp authhead"><span class="wm"><span class="mark"></span>SteelPass</span><span class="row gap8"><button class="btn ib" data-a="theme" aria-label="${S.theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}">${ic(S.theme === "dark" ? "sun" : "moon")}</button></span></header><div class="center">${inner}</div><footer class="row sp wrap t12 mu authfoot"><span class="mono">${esc(location.host)}</span><span class="row">${ic("shield", "s16")}End-to-end encrypted. Nobody at ${esc(vault.me?.org ?? (vault.orgName || "your organization"))} can read your passwords.</span></footer></div>`;

// ---------------- render ----------------
let lastPath: string | null = null;

export function render(): void {
  document.documentElement.dataset.sp = S.theme;
  const cur = match(location.pathname);
  const { r, id } = cur;
  S.cur = cur;
  const redirect = guard(r);
  if (redirect) {
    go(redirect, true);
    return;
  }
  if (lastPath !== location.pathname) S.data = {};
  let html: Html;
  if (r.area === "auth") html = lockBar() + r.view(id);
  else {
    const mg = r.area === "admin" || r.area === "owner";
    const nav = navFor[r.area]?.(r.path) ?? "";
    html = topBar(r.area) + lockBar() + (mg ? secBar() : "") + `<div class="shell"><nav class="side" aria-label="${mg ? "Management" : "Vault"} navigation">${nav}</nav><main id="main">${r.view(id)}</main></div>`;
  }
  const active = document.activeElement as HTMLInputElement | null;
  const fid = active?.id;
  const sel = active?.selectionStart ?? null;
  $("#app")!.innerHTML = html;
  if (fid && lastPath === location.pathname) {
    const el = document.getElementById(fid) as HTMLInputElement | null;
    if (el) {
      el.focus({ preventScroll: true });
      try {
        if (sel !== null) el.setSelectionRange(sel, sel);
      } catch {
        // not a text input
      }
    }
  }
  document.title = `${r.name} · SteelPass`;
  if (lastPath !== location.pathname) {
    lastPath = location.pathname;
    S.data = {};
    $("#pgh")?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
  r.after?.(id);
}

/** Full navigation to the other origin; that origin has its own session. */
function leave(url: string): string | null {
  location.href = url;
  return null;
}

function guard(r: Route): string | null {
  const me = vault.me;
  if (r.needs === "none") return null;
  if (!me) {
    if (r.needs === "unlocked") returnTo = location.pathname; // come back here after sign-in and unlock
    return "/signin";
  }
  if (me.user.status === "setup_incomplete" && r.path !== "/setup") return "/setup";
  if (r.needs === "unlocked" && !vault.unlocked) {
    returnTo = location.pathname;
    return "/unlock";
  }
  if (r.needs === "unlocked" && !me.orgReady) return "/setup/organization";
  if ((r.area === "admin" || r.area === "owner") && me.user.role === "member") return "/vault"; // no admin side for members (D47)
  // Management lives on its own origin (decision B2); member screens on the public one.
  const mg = r.area === "admin" || r.area === "owner";
  if (mg && me.listener === "public") return leave(me.mgmtOrigin + location.pathname);
  if (r.area === "member" && me.listener === "mgmt") return leave(me.publicOrigin + location.pathname);
  return null;
}

// ---------------- locking ----------------
let lastActivity = Date.now();

export async function lockNow(auto: boolean): Promise<void> {
  const cleared = await clearClipboard();
  vault.lock();
  S.revealed.clear();
  S.screen = {};
  S.dirty = false;
  S.autoLocked = auto;
  S.screen.clipCleared = cleared;
  if (modal) closeM();
  import("./screens/generator").then((g) => g.wipeGenerator());
  import("./screens/entries").then((m) => m.wipeDraft());
  go("/unlock", true);
}

function idleWatch(): void {
  for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) addEventListener(ev, () => (lastActivity = Date.now()), { passive: true });
  setInterval(() => {
    const idle = vault.me?.policy.idleSeconds ?? 900;
    if (vault.unlocked && Date.now() - lastActivity > idle * 1000) void lockNow(true);
  }, 5000);
}

// ---------------- events ----------------
function delegate(): void {
  document.addEventListener("click", (e) => {
    const t = e.target as HTMLElement;
    const a = t.closest<HTMLElement>("[data-a]");
    if (a) {
      if (a.getAttribute("aria-disabled") === "true") {
        e.preventDefault();
        return;
      }
      const fn = A[a.dataset.a!];
      if (fn) {
        if (a.tagName !== "A" || a.dataset.a !== "chip") e.preventDefault();
        void Promise.resolve(fn(a, e)).catch(errorToast);
        if (a.tagName === "A" && a.dataset.a === "chip") {
          e.preventDefault();
          go("/vault");
        }
        return;
      }
    }
    const link = t.closest<HTMLAnchorElement>("a[href]");
    if (link && link.origin === location.origin && !link.target && !e.metaKey && !e.ctrlKey && !e.shiftKey) {
      e.preventDefault();
      go(link.pathname);
    }
  });
  document.addEventListener("input", (e) => {
    const t = (e.target as HTMLElement).closest<HTMLInputElement>("[data-i]");
    if (t) I[t.dataset.i!]?.(t, e);
  });
  document.addEventListener("change", (e) => {
    const t = (e.target as HTMLElement).closest<HTMLInputElement>("[data-c]");
    if (t) I[t.dataset.c!]?.(t, e);
  });
  document.addEventListener("submit", (e) => {
    const f = (e.target as HTMLElement).closest<HTMLFormElement>("[data-f]");
    if (f) {
      e.preventDefault();
      void Promise.resolve(F[f.dataset.f!]?.(f, e)).catch(errorToast);
    }
  });
  addEventListener("popstate", () => {
    if (modal && !modal.locked) closeM();
    render();
  });
}

A.close = () => closeM();
A.pkGo = () => pkGo();
A.ctGo = () => ctGo();
I.ctype = (t) => ctypeInput(t);
A.lockNow = () => lockNow(false);
A.theme = () => {
  S.theme = S.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("sp-theme", S.theme); // a display preference, never a secret
  } catch {
    // storage blocked: the choice lasts for this tab only
  }
  render();
  toast(S.theme === "dark" ? C.toast.themeDark : C.toast.themeLight, S.theme === "dark" ? "moon" : "sun", 2000);
};
A.signout = async () => {
  await import("./api").then((m) => m.post("/api/auth/signout")).catch(() => {});
  await lockNow(false);
  vault.me = null;
  go("/signin", true);
};
A.cancelRecovery = async () => {
  await import("./api").then((m) => m.post("/api/admin/recovery/cancel"));
  await vault.refreshMe();
  toast("Recovery cancelled.", "x");
  render();
};
A.retry = () => {
  S.screen = {};
  render();
};

export function start(): void {
  try {
    const t = localStorage.getItem("sp-theme");
    S.theme = t === "dark" || t === "light" ? t : matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  } catch {
    S.theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  initModalKeys();
  delegate();
  idleWatch();
  vault.onChange(() => {
    if (S.cur && S.cur.r.needs !== "none") render();
  });
  setUnauthorizedHandler(() => {
    const wasIn = vault.me !== null;
    vault.lock();
    vault.me = null;
    S.revealed.clear();
    if (modal) closeM();
    go(wasIn ? "/state/expired" : "/signin", true);
  });
  render();
  renderModal();
}

export { ApiError };
