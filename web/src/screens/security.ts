// Security (passkeys, sessions, master password, own fingerprint) and
// My activity (routes /security, /activity).
import { api, get, post } from "../api";
import { A, F, I, pageHead, render, route, S } from "../app";
import { C } from "../copy";
import { checkMasterPassword, meterReading } from "../generator/masterPassword";
import { strengthLabel } from "../generator/generate";
import { $, ago, bdg, esc, fieldErr, fmtTime, ic, meter, when } from "../ui/dom";
import { confirmType, errorText, errorToast, listState, M, modal, needPasskey, openM, renderModal, closeM, toast } from "../ui/ui";
import { vault } from "../vault";
import { custodianCard } from "./recovery";
import { createPasskey, passkeyKind } from "../webauthn";

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

interface SecData {
  passkeys: Json[];
  minimum: number;
  sessions: Json[];
}

async function loadSecurity(): Promise<void> {
  try {
    const [pk, ss] = await Promise.all([get<Json>("/api/me/passkeys"), get<Json>("/api/me/sessions")]);
    S.screen.sec = { passkeys: pk.passkeys ?? [], minimum: pk.minimum, sessions: ss.sessions ?? [] } as SecData;
  } catch {
    S.screen.sec = "error";
  }
  render();
}

const KIND: Record<string, string> = { platform: "Platform", "security-key": "Security key", phone: "Phone" };

route("/security", {
  area: "member", name: "Security", needs: "unlocked",
  view: () => {
    const d = S.screen.sec as SecData | "error" | undefined;
    const st = d === undefined ? "loading" : d === "error" ? "error" : "populated";
    const mp = (S.screen.mpf ?? {}) as Record<string, string>;
    const fp = vault.myFingerprint();
    const pkTable = () => {
      const x = d as SecData;
      return `<div class="ovx"><table class="stack dense"><thead><tr><th>Name</th><th>Type</th><th>Added</th><th>Last used</th><th><span class="sr">Actions</span></th></tr></thead><tbody>${x.passkeys
        .map((k) => `<tr><td class="b" data-l="Name">${esc(k.name)}</td><td class="mu" data-l="Type">${esc(KIND[k.kind] ?? k.kind)}</td><td class="mu" data-l="Added">${esc(when(k.addedAt))}</td><td data-l="Last used">${esc(ago(k.lastUsedAt))}</td><td class="ta-right nowrap" data-l=""><button class="btn bg sm" data-a="renamePk" data-x="${k.id}">${C.btn.renamePk}</button><button class="btn bd sm" data-a="removePk" data-x="${k.id}" aria-label="${C.btn.removePk}: ${esc(k.name)}">${ic("trash", "s16")}Remove</button></td></tr>`)
        .join("")}</tbody></table></div>`;
    };
    const x = d && d !== "error" ? d : null;
    return pageHead("Security", "Your passkeys, sessions and master password.") + adminCard() + custodianCard() + `
 <section class="card ovh"><div class="row sp wrap cardhead gap12"><div class="col"><h2 class="t16 b">Passkeys</h2><span class="t12 mu">At least ${x?.minimum ?? 2} are required. You have ${x ? x.passkeys.length : "…"}.</span></div><button class="btn bs" data-a="addPk">${ic("plus")}${C.btn.addPasskey}</button></div>
  ${st === "populated" ? pkTable() : `<div class="pad16">${listState("passkeys", st, () => "")}</div>`}</section>
 <section class="card ovh"><div class="row sp wrap cardhead gap12"><div class="col"><h2 class="t16 b">Active sessions</h2><span class="t12 mu">${x ? x.sessions.length : "…"} sessions</span></div><button class="btn bd" data-a="signoutAll" ${!x || x.sessions.length < 2 ? "disabled" : ""}>${ic("logout")}${C.btn.signoutAll}</button></div>
  ${(x?.sessions ?? []).map((s) => `<div class="row wrap gap12 sessrow"><span class="col grow"><span class="b">${esc(s.client || "Browser")}</span><span class="t12 mu">${esc(s.network)} · ${s.current ? "This session" : esc(ago(s.lastSeenAt))}</span></span>${s.current ? bdg("This session", "so", "check") : `<button class="btn bg sm" data-a="endSession" data-x="${s.id}">Sign out</button>`}</div>`).join("")}</section>
 <section class="card pad col gap12"><h2 class="t16 b">Your key fingerprint</h2><p class="t12 mu">Read this to a folder owner when they share with you. It proves the key they encrypt to is really yours.</p><div class="fpgrid mono b t16 mw640" aria-label="Fingerprint ${fp.join(" ")}">${fp.map((g) => `<span>${g}</span>`).join("")}</div></section>
 <section class="card pad row wrap gap32 ai-start"><div class="col gap6 mpinfo"><h2 class="t16 b">Change master password</h2><p class="t12 mu">Re-encrypts your account key on this device. Nobody else can see or reset it.</p></div>
  <form class="col gap14 mpform" data-f="changeMp" novalidate>
   <div><label class="lbl" for="cm1">Current master password</label><input id="cm1" class="inp mono ${mp.e1 ? "err" : ""}" type="password" autocomplete="current-password">${fieldErr("cm1", mp.e1)}</div>
   <div><label class="lbl" for="cm2">New master password</label><input id="cm2" class="inp mono ${mp.e2 ? "err" : ""}" type="password" autocomplete="new-password" data-i="cmNew"><div id="cmm" class="mt8">${meter(0)}</div>${fieldErr("cm2", mp.e2)}</div>
   <div><label class="lbl" for="cm3">Type the new one again</label><input id="cm3" class="inp mono ${mp.e3 ? "err" : ""}" type="password" autocomplete="new-password">${fieldErr("cm3", mp.e3)}</div>
   <button class="btn bp as-end" ${S.screen.mpBusy ? "disabled" : ""}>${S.screen.mpBusy ? "Re-encrypting…" : C.btn.changeMp}</button></form></section>`;
  },
  after: () => {
    if (S.screen.sec === undefined && !S.screen.secLoading) {
      S.screen.secLoading = true;
      void loadSecurity().finally(() => (S.screen.secLoading = false));
    }
  },
});

const reloadSecurity = () => {
  S.screen.sec = undefined;
  render();
};

A.addPk = () =>
  needPasskey(C.btn.addPasskey, "New security key or device", async () => {
    const b = await post<Json>("/api/me/passkeys/begin");
    const credential = await createPasskey(b.options);
    await post("/api/me/passkeys/finish", { ceremony: b.ceremony, name: "New passkey", kind: passkeyKind(credential), credential });
    toast(C.toast.pkAdded, "key");
    reloadSecurity();
  });

A.renamePk = (t) => {
  const k = (S.screen.sec as SecData).passkeys.find((x) => x.id === t.dataset.x);
  openM({ t: "pkName", id: t.dataset.x, v: k?.name ?? "", err: "" });
};
M.pkName = (m) => `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="pnt" data-f="pkName" novalidate><h2 id="pnt" class="t20 b">Rename passkey</h2><div><label class="lbl" for="pkn">Name</label><input id="pkn" class="inp ${m.err ? "err" : ""}" value="${esc(m.v)}" autofocus>${fieldErr("pkn", m.err as string)}</div><div class="row jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bp">Save name</button></div></form>`;
F.pkName = async (f) => {
  const m = modal!;
  const v = $<HTMLInputElement>("#pkn", f)!.value.trim();
  if (!v) {
    m.err = "Give the passkey a name you will recognise.";
    return renderModal();
  }
  try {
    await api("PATCH", `/api/me/passkeys/${m.id}`, { name: v });
    closeM();
    toast(C.toast.pkRenamed);
    reloadSecurity();
  } catch (e) {
    m.err = errorText(e);
    renderModal();
  }
};

A.removePk = (t) => {
  const d = S.screen.sec as SecData;
  const k = d.passkeys.find((x) => x.id === t.dataset.x)!;
  if (d.passkeys.length <= d.minimum) return openM({ t: "info", title: "You need two passkeys", body: C.err.pkMin, icon: "key" });
  confirmType({
    title: `Remove “${k.name}”?`, body: "You can't sign in with it any more. Your other passkeys keep working.", phrase: k.name, cta: C.btn.removePk, icon: "trash", passkey: true,
    then: async () => {
      await api("DELETE", `/api/me/passkeys/${k.id}`, { passkey: await vault.actionProof("passkey.remove", { id: k.id }) });
      toast(C.toast.pkRemoved, "trash");
      reloadSecurity();
    },
  });
};

A.endSession = async (t) => {
  await api("DELETE", `/api/me/sessions/${t.dataset.x}`);
  toast("Session ended.", "logout");
  reloadSecurity();
};

A.signoutAll = () => {
  const n = (S.screen.sec as SecData).sessions.length - 1;
  needPasskey("Sign out of every other session", `${n} sessions end now`, async () => {
    await post("/api/me/sessions/end-all", { passkey: await vault.actionProof("session.end_all", {}) });
    toast(C.toast.signedOutAll, "logout");
    reloadSecurity();
  });
};

const personalWords = () => [vault.me!.org, ...vault.me!.user.email.split(/[@.]/)];

I.cmNew = (t) => {
  const { bits, guessable } = meterReading(t.value, personalWords());
  $("#cmm")!.innerHTML = meter(bits) + `<p class="t12 mono mt6">${t.value ? (guessable ? "Too guessable" : `${bits} bits · ${strengthLabel(bits)}`) : ""}</p>`;
};

F.changeMp = async (f) => {
  const a = $<HTMLInputElement>("#cm1", f)!.value, b = $<HTMLInputElement>("#cm2", f)!.value, c = $<HTMLInputElement>("#cm3", f)!.value;
  const e: Record<string, string> = {};
  if (!a) e.e1 = "Enter your current master password.";
  const problem = checkMasterPassword(b, personalWords());
  if (problem) e.e2 = C.err[problem];
  if (!e.e2 && b !== c) e.e3 = C.err.mpMatch;
  S.screen.mpf = e;
  if (Object.keys(e).length) return render();
  S.screen.mpBusy = true;
  render();
  await new Promise((r) => setTimeout(r, 30));
  try {
    // The current password is checked locally first; the passkey is asked inside.
    await vault.changeMasterPassword(a, b);
    S.screen.mpf = {};
    toast(C.toast.mpChanged, "lock");
  } catch (err) {
    S.screen.mpf = err instanceof Error && err.name === "CryptoError" ? { e1: "That master password is wrong." } : {};
    if (!(err instanceof Error && err.name === "CryptoError")) errorToast(err);
  } finally {
    S.screen.mpBusy = false;
    render();
  }
};

// ---------------- /activity ----------------
const LABEL: Record<string, string> = {
  "auth.signin": "Signed in with passkey", "auth.fail": "Failed sign-in", "auth.reauth": "Confirmed with passkey", "auth.signout": "Signed out",
  "vault.unlock": "Unlocked vault", "vault.unlock_fail": "Failed unlock", "entry.create": "Added password", "entry.edit": "Edited password",
  "entry.delete": "Deleted password", "entry.reveal": "Revealed password", "entry.copy": "Copied password", "folder.create": "Created folder",
  "folder.rename": "Renamed folder", "folder.share": "Shared folder", "folder.role": "Changed role", "folder.revoke": "Removed access",
  "folder.rotate": "Rotated folder key", "folder.rotate_prepare": "Prepared key rotation", "passkey.add": "Added passkey", "passkey.remove": "Removed passkey",
  "passkey.rename": "Renamed passkey", "session.end": "Ended a session", "session.end_all": "Signed out everywhere", "mp.change": "Changed master password",
  "invite.use": "Accepted invite", "directory.sign": "Verified a person's keys", "root.update": "Signed organization record",
};

const today = () => new Date().toISOString().slice(0, 10);
const weekAgo = () => new Date(Date.now() - 7 * 864e5).toISOString().slice(0, 10);

function item(ev: Json): string {
  const e = vault.entries.get(ev.targetId);
  if (ev.targetType === "entry") return e ? e.t : "A password you can no longer see";
  if (ev.targetType === "folder") {
    const f = vault.folders.get(ev.targetId)?.name ?? "A folder";
    const u = ev.detail?.to || ev.detail?.user;
    return u ? `${f} ${ev.action === "folder.revoke" ? "×" : "→"} ${vault.name(u)}` : f;
  }
  if (ev.action === "vault.unlock_fail") return "Wrong master password";
  return "–";
}

route("/activity", {
  area: "member", name: "My activity", needs: "unlocked",
  view: () => {
    const a = (S.screen.act ??= { from: weekAgo(), to: today(), err: "", rows: undefined }) as { from: string; to: string; err: string; rows?: Json[] | "error" };
    const st = a.rows === undefined ? "loading" : a.rows === "error" ? "error" : a.rows.length ? "populated" : "empty";
    return pageHead("My activity", "Everything your account did. Each event is also in the organization's tamper-evident audit log.") +
      `<form class="row wrap gap12 ai-end" data-f="act" novalidate><div><label class="lbl t12" for="af">From</label><input id="af" type="date" class="inp mono w180" value="${a.from}"></div><div><label class="lbl t12" for="at">To</label><input id="at" type="date" class="inp mono w180" value="${a.to}"></div><button class="btn bs">Apply dates</button>${a.err ? `<p class="help e basis100">${ic("x", "s16")}${esc(a.err)}</p>` : ""}</form>` +
      listState("activity", st, () => {
        const rows = a.rows as Json[];
        return `<div class="tbw"><table class="stack dense"><thead><tr><th>When</th><th>What</th><th>Item</th><th>Device</th></tr></thead><tbody>${rows
          .map((r) => {
            const what = LABEL[r.action] ?? r.action;
            const b = /fail|revoke|remove/.test(r.action) ? bdg(what, "re", "alert") : /reveal|copy/.test(r.action) ? bdg(what, "so", "eye") : esc(what);
            return `<tr><td class="mono t12" data-l="When">${esc(fmtTime(r.at))}</td><td data-l="What">${b}</td><td data-l="Item">${esc(item(r))}</td><td class="mu" data-l="Device">${esc(r.device)}</td></tr>`;
          }).join("")}</tbody></table></div><p class="t12 mu">${rows.length} events</p>`;
      });
  },
  after: () => {
    const a = S.screen.act;
    if (a && a.rows === undefined && !a.loading) {
      a.loading = true;
      get<Json>(`/api/me/activity?from=${a.from}&to=${a.to}`).then((r) => (a.rows = r.events ?? [])).catch(() => (a.rows = "error")).finally(() => {
        a.loading = false;
        render();
      });
    }
  },
});

F.act = (f) => {
  const from = $<HTMLInputElement>("#af", f)!.value, to = $<HTMLInputElement>("#at", f)!.value;
  if (from > to) {
    S.screen.act.err = "The start date must be on or before the end date.";
  } else S.screen.act = { from, to, err: "", rows: undefined };
  render();
};

/** Admins and Owners reach the admin console from their account; members never see it (D47). */
function adminCard(): string {
  const me = vault.me;
  if (!me || me.user.role === "member" || !me.mgmtOrigin) return "";
  return `<section class="card pad row wrap sp gap12"><div class="col gap4"><h2 class="t16 b">Admin console</h2><p class="t12 mu">You are ${me.user.role === "owner" ? "an Owner" : "an Admin"}. The console opens on its own address over WireGuard, with its own sign-in.</p></div><a class="btn bp" href="${me.mgmtOrigin}/admin">${ic("shield")}${C.btn.adminConsole}</a></section>`;
}
