// Vault: list, password detail, add and edit (routes /vault, /vault/:id,
// /vault/new, /vault/:id/edit). Secrets are fetched and decrypted only on
// reveal or copy, after a passkey check, and dropped on navigation and lock.
import { A, F, go, I, pageHead, render, route, S } from "../app";
import { C } from "../copy";
import type { Secret } from "../crypto/entry";
import { $, av, bdg, esc, fieldErr, ic, ini, pwChars, when } from "../ui/dom";
import { closeM, confirmType, copyText, errorToast, M, needPasskey, openM, toast } from "../ui/ui";
import { vault, type EntryView } from "../vault";
import { genPanel, newPassword, genState } from "./generator";
import { notFound } from "./auth";

const roleB = (r: string) => bdg(r[0]!.toUpperCase() + r.slice(1), r === "owner" ? "so" : "ou", r === "owner" ? "key" : r === "editor" ? "edit" : "eye");

// ---------------- /vault ----------------
const vaultRows = (): string => {
  const q = S.q.trim().toLowerCase();
  const rows = vault.allEntries().filter((e) => (S.chip === "all" || e.folderId === S.chip) && (!q || `${e.t} ${e.u} ${e.w}`.toLowerCase().includes(q)));
  if (!rows.length)
    return `<div class="card pad col ai-center ta-center gap8">${ic("search", "s24")}<p class="b">${C.empty.search[0]}</p><p class="t12 mu">${C.empty.search[1]}</p><button class="btn bs sm" data-a="clearSearch">Clear search and filter</button></div>`;
  return `<div class="tbw"><table class="stack"><thead><tr><th>Title</th><th>Username</th><th>Folder</th><th>Updated</th></tr></thead><tbody>${rows
    .map((e) => `<tr><td data-l="Title"><span class="row gap12"><span class="av rsq" aria-hidden="true">${esc(ini(e.t))}</span><a class="rowbtn" href="/vault/${e.id}">${esc(e.t)}</a></span></td><td class="mono t12" data-l="Username">${esc(e.u)}</td><td data-l="Folder"><span class="row">${ic("folder", "s16")}${esc(vault.folders.get(e.folderId)?.name ?? "")}</span></td><td class="mu" data-l="Updated">${esc(when(e.updatedAt))}</td></tr>`)
    .join("")}</tbody></table></div><p class="t12 mu">${rows.length} of ${vault.entries.size} passwords</p>`;
};

route("/vault", {
  area: "member", name: "Vault", needs: "unlocked",
  view: () => {
    const head = pageHead("All passwords", "", `<a class="btn bp" href="/vault/new">${ic("plus")}${C.btn.addPw}</a>`);
    if (vault.entries.size === 0 && vault.folders.size >= 0 && !S.q) {
      return head + pendingBanner() + (vault.folders.size === 0 ? noFolderNote() : "") + emptyVault();
    }
    const chips = [...vault.folders.values()].sort((a, b) => a.name.localeCompare(b.name));
    return head + pendingBanner() + `
 <div class="fw mw560"><span class="inl">${ic("search")}</span><label for="vq" class="sr">Search passwords</label><input id="vq" class="inp pl" type="search" placeholder="Search by title, username or website" value="${esc(S.q)}" data-i="vq"></div>
 <div class="row wrap" role="group" aria-label="Filter by folder"><button class="chip" data-a="chip" data-x="all" aria-pressed="${S.chip === "all"}">All</button>${chips.map((f) => `<button class="chip" data-a="chip" data-x="${f.id}" aria-pressed="${S.chip === f.id}">${esc(f.name)}</button>`).join("")}</div>
 <div id="vrows" class="col gap8">${vaultRows()}</div>`;
  },
});

const emptyVault = () =>
  `<div class="card emptycard"><span class="iconbox64">${ic("lock", "s32")}</span><h2 class="t20 b">${esc(C.empty.vault[0])}</h2><p class="mu mw440">${esc(C.empty.vault[1])}</p><a class="btn bp" href="/vault/new">${ic("plus")}${C.btn.addFirst}</a></div>`;

const noFolderNote = () => `<div class="note">${ic("info")}<p class="t12">Passwords live in folders. Saving your first password creates a private folder called “Personal”.</p></div>`;

/** Folders that wait for a key rotation after someone was removed (A4). */
export const pendingBanner = (): string => {
  const pend = [...vault.folders.values()].filter((f) => f.pending && f.role !== "viewer");
  if (!pend.length) return "";
  return `<div class="note warn" role="status">${ic("alert")}<div class="col gap4"><p class="b">${pend.length === 1 ? `“${esc(pend[0]!.name)}” needs a new key` : `${pend.length} folders need a new key`}</p><p class="t12 mu">Someone lost access. Rotate the key so anything they cached can't open new data. Saving is paused until then.</p></div><a class="btn bs sm ml-auto" href="/folders/${pend[0]!.id}">Open folder settings</a></div>`;
};

I.vq = (t) => {
  S.q = t.value;
  $("#vrows")!.innerHTML = vaultRows();
};
A.chip = (t) => {
  S.chip = t.dataset.x!;
  if (S.cur?.r.path !== "/vault") return;
  render();
};
A.clearSearch = () => {
  S.q = "";
  S.chip = "all";
  render();
};

// ---------------- /vault/:id ----------------
route("/vault/:id", {
  area: "member", name: "Password detail", needs: "unlocked",
  view: (id) => {
    const e = vault.entries.get(id!);
    if (!e) return notFound();
    const f = vault.folders.get(e.folderId)!;
    const rev = S.revealed.get(e.id);
    const canEdit = f.role !== "viewer";
    return `<nav class="row t12 mu" aria-label="Breadcrumb"><a class="lk fw4" href="/vault">All passwords</a>${ic("chev", "s16")}<span>${esc(e.t)}</span></nav>` +
      pageHead(e.t, `${ic("folder", "s16")} ${esc(f.name)} · updated ${esc(when(e.updatedAt))} by ${esc(vault.name(e.updatedBy))}`,
        canEdit ? `<a class="btn bs" href="/vault/${e.id}/edit">${ic("edit")}${C.btn.edit}</a><button class="btn bd" data-a="delEntry" data-x="${e.id}">${ic("trash")}${C.btn.del}</button>` : "", `/vault/${e.id}`) + `
 <div class="g2 ai-start">
  <section class="card ovh">
   <div class="row fieldrow"><div class="col grow"><span class="t12 mu">Username</span><span class="mono">${esc(e.u)}</span></div><button class="btn bg ib" data-a="copyUser" data-x="${e.id}" aria-label="${C.btn.copyUser}">${ic("copy")}</button></div>
   <div class="row fieldrow"><div class="col grow"><span class="t12 mu">Password</span>${rev !== undefined ? `<span class="mono pwbig">${pwChars(rev)}</span>` : `<span class="mono dots" aria-label="Password hidden">••••••••••••••••</span>`}</div><button class="btn bg ib" data-a="reveal" data-x="${e.id}" aria-label="${rev !== undefined ? C.btn.hide : C.btn.reveal}">${ic(rev !== undefined ? "eyeoff" : "eye")}</button><button class="btn bg ib" data-a="copyPw" data-x="${e.id}" aria-label="${C.btn.copyPw}">${ic("copy")}</button></div>
   <div class="row fieldrow"><div class="col grow"><span class="t12 mu">Website</span>${e.w ? `<a class="lk mono t12 fw4" href="${esc(safeUrl(e.w))}" target="_blank" rel="noopener noreferrer">${esc(e.w)}</a>` : '<span class="mu">–</span>'}</div>${e.w ? ic("ext", "s16") : ""}<span class="w14"></span></div>
   <div class="col notesrow"><span class="t12 mu">Notes</span>${S.screen.notes?.[e.id] !== undefined ? `<p class="prewrap">${esc(S.screen.notes[e.id])}</p>` : `<p class="t12 mu">Shown with the password.</p>`}</div>
  </section>
  <section class="card pad col gap12"><div class="row sp"><h2 class="t16 b">Who has access</h2><a class="lk t12" href="/folders/${f.id}">Folder settings</a></div>
   <div id="whoacc" class="col gap12"><p class="t12 mu">Loading…</p></div>
   <p class="t12 mu">Access comes from the folder. Admins and Owners can't see this password unless they are folder members.</p>
   ${f.role === "owner" ? `<a class="btn bs as-start" href="/folders/${f.id}/share">${ic("share")}${C.btn.share}</a>` : ""}</section>
 </div>`;
  },
  after: (id) => {
    const e = vault.entries.get(id!);
    if (!e) return;
    void vault.members(e.folderId).then((ms) => {
      const el = $("#whoacc");
      if (el) el.innerHTML = ms.map((m) => `<div class="row gap10">${av(vault.name(m.userId))}<span class="grow">${esc(vault.name(m.userId))}${m.userId === vault.me!.user.id ? " (you)" : ""}</span>${roleB(m.role)}</div>`).join("");
    }).catch(() => {});
  },
});

/** Only http(s) links are clickable; anything else (javascript:, data:) is shown as text. */
function safeUrl(u: string): string {
  try {
    const x = new URL(u);
    return x.protocol === "https:" || x.protocol === "http:" ? x.href : "#";
  } catch {
    return "#";
  }
}

async function fetchSecret(id: string, purpose: "reveal" | "copy"): Promise<Secret> {
  return vault.secret(id, purpose);
}

/** Reveal and copy always need a fresh passkey check unless one happened in the last 5 minutes (A3). */
function withSecret(id: string, purpose: "reveal" | "copy", label: string, use: (sec: Secret) => void): void {
  const title = vault.entries.get(id)?.t ?? "";
  fetchSecret(id, purpose).then(use).catch((e) => {
    if (e?.code !== "stepup_required") return errorToast(e);
    needPasskey(label, title, async () => {
      await vault.stepUp();
      use(await fetchSecret(id, purpose));
    });
  });
}

A.reveal = (t) => {
  const id = t.dataset.x!;
  if (S.revealed.has(id)) {
    S.revealed.delete(id);
    if (S.screen.notes) delete S.screen.notes[id];
    return render();
  }
  withSecret(id, "reveal", C.btn.reveal, (sec) => {
    S.revealed.set(id, sec.p);
    S.screen.notes = { ...(S.screen.notes ?? {}), [id]: sec.n };
    render();
  });
};
A.copyPw = (t) => withSecret(t.dataset.x!, "copy", C.btn.copyPw, (sec) => void copyText(sec.p, "pw", vault.me!.policy.clipboardSeconds));
A.copyUser = (t) => copyText(vault.entries.get(t.dataset.x!)!.u, "user");
A.delEntry = (t) => {
  const e = vault.entries.get(t.dataset.x!)!;
  confirmType({
    title: `Delete “${e.t}”?`, body: `This removes it for everyone in ${esc(vault.folders.get(e.folderId)!.name)}. It can't be undone.`, phrase: e.t, cta: C.btn.del, icon: "trash",
    then: async () => {
      await vault.deleteEntry(e.id);
      toast(C.toast.deleted, "trash");
      go("/vault");
    },
  });
};

// ---------------- /vault/new and /vault/:id/edit ----------------
interface Draft {
  _id: string;
  t: string;
  u: string;
  p: string;
  w: string;
  n: string;
  folder: string;
  show: boolean;
  gen: boolean;
  errs: Record<string, string>;
  loaded: boolean;
  saving: boolean;
}

let draft: Draft | null = null;

function writableFolders() {
  return [...vault.folders.values()].filter((f) => f.role !== "viewer" && f.key && !f.pending).sort((a, b) => a.name.localeCompare(b.name));
}

const entryForm = (id?: string): string => {
  const e = id ? vault.entries.get(id) : null;
  if (id && !e) return notFound();
  if (!draft || draft._id !== (id ?? "new")) {
    const first = writableFolders()[0];
    draft = { _id: id ?? "new", t: e?.t ?? "", u: e?.u ?? "", p: "", w: e?.w ?? "https://", n: "", folder: e?.folderId ?? (S.chip !== "all" ? S.chip : first?.id ?? ""), show: false, gen: false, errs: {}, loaded: !e, saving: false };
  }
  const d = draft;
  const er = d.errs;
  const folders = writableFolders();
  return pageHead(id ? "Edit password" : "Add password", id ? esc(e!.t) : "Saved to your vault, encrypted on this device.", "", id ? `/vault/${id}/edit` : "/vault/new") + `
 ${S.dirty ? `<div class="note warn" role="status">${ic("info")}<p><span class="b">Unsaved changes.</span> <span class="mu">Leaving asks before discarding them.</span></p></div>` : ""}
 ${!d.loaded ? `<div class="note">${ic("key")}<p class="t12">Confirm with your passkey to load the current password and notes.</p><button class="btn bs sm ml-auto" data-a="efLoad">${ic("key")}${C.btn.usePasskey}</button></div>` : ""}
 <form class="col gap18 mw680" data-f="saveEntry" novalidate>
  <div><label class="lbl" for="ef-t">Title</label><input id="ef-t" class="inp ${er.t ? "err" : ""}" value="${esc(d.t)}" data-i="ef" data-k="t" placeholder="For example: BK Internet Banking">${fieldErr("ef-t", er.t)}</div>
  <div><label class="lbl" for="ef-u">Username</label><input id="ef-u" class="inp mono" value="${esc(d.u)}" data-i="ef" data-k="u" autocomplete="off"></div>
  <div class="relative"><label class="lbl" for="ef-p">Password</label><div class="row gap8"><div class="fw grow"><input id="ef-p" class="inp mono ${er.p ? "err" : ""}" type="${d.show ? "text" : "password"}" value="${esc(d.p)}" data-i="ef" data-k="p" autocomplete="new-password" ${d.loaded ? "" : "disabled"}><span class="inr"><button type="button" class="btn bg ib" data-a="efShow" aria-label="${d.show ? "Hide" : "Show"} password">${ic(d.show ? "eyeoff" : "eye")}</button></span></div><button type="button" class="btn bs" data-a="efGen" aria-expanded="${d.gen}" aria-controls="genpop" ${d.loaded ? "" : "disabled"}>${ic("refresh")}${C.btn.generate}</button></div>${fieldErr("ef-p", er.p)}
   ${d.gen ? `<div id="genpop" class="card genpop" role="dialog" aria-label="Password generator">${genPanel(true)}</div>` : ""}</div>
  <div><label class="lbl" for="ef-w">Website</label><input id="ef-w" class="inp mono ${er.w ? "err" : ""}" value="${esc(d.w)}" data-i="ef" data-k="w" inputmode="url">${fieldErr("ef-w", er.w)}</div>
  <div><label class="lbl" for="ef-folder">Folder</label><select id="ef-folder" class="inp" data-c="ef" data-k="folder">${folders.length ? folders.map((f) => `<option value="${f.id}" ${d.folder === f.id ? "selected" : ""}>${esc(f.name)} · ${f.members === 1 ? "only you" : f.members + " people"}</option>`).join("") : '<option value="">Personal · only you (created on save)</option>'}</select><p class="help">Moving it to another folder changes who can see it.</p></div>
  <div><label class="lbl" for="ef-n">Notes</label><textarea id="ef-n" class="inp" rows="3" data-i="ef" data-k="n" ${d.loaded ? "" : "disabled"}>${esc(d.n)}</textarea></div>
  <div class="row wrap jc-end gap12 formfoot"><button type="button" class="btn bs" data-a="efCancel">${C.btn.cancel}</button><button class="btn bp" ${d.saving || !d.loaded ? "disabled" : ""}>${id ? C.btn.saveChanges : C.btn.savePw}</button></div>
 </form>`;
};

route("/vault/new", { area: "member", name: "Add password", needs: "unlocked", view: () => entryForm() });
route("/vault/:id/edit", { area: "member", name: "Edit password", needs: "unlocked", view: (id) => entryForm(id) });

I.ef = (t) => {
  if (!draft) return;
  (draft as unknown as Record<string, string>)[t.dataset.k!] = t.value;
  if (!S.dirty) {
    S.dirty = true;
    render();
  }
};
A.efShow = () => {
  draft!.show = !draft!.show;
  render();
};
A.efGen = () => {
  draft!.gen = !draft!.gen;
  if (draft!.gen) newPassword();
  render();
};
A.efLoad = () =>
  withSecret(draft!._id, "reveal", "Edit password", (sec) => {
    draft!.p = sec.p;
    draft!.n = sec.n;
    draft!.loaded = true;
    render();
  });
A.genUse = () => {
  draft!.p = genState().pw;
  draft!.gen = false;
  draft!.show = true;
  S.dirty = true;
  render();
  toast("Generated password added. Save to keep it.", "check");
};
A.efCancel = () => {
  const back = draft?._id === "new" ? "/vault" : `/vault/${draft?._id}`;
  if (!S.dirty) {
    draft = null;
    return go(back);
  }
  openM({ t: "leave", back });
};

export function askLeave(path: string): void {
  openM({ t: "leave", back: path });
}

M.leave = () => `<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="lvt"><h2 id="lvt" class="t20 b">Leave without saving?</h2><p class="mu">Your changes will be lost. The saved version stays as it was.</p><div class="row wrap jc-end gap12"><button class="btn bd" data-a="leaveGo">${ic("x")}Discard changes</button><button class="btn bp" data-a="close" autofocus>Keep editing</button></div></div>`;
A.leaveGo = () => {
  const back = (S.screen.leaveTo as string) ?? "/vault";
  closeM();
  S.dirty = false;
  draft = null;
  go(back);
};

F.saveEntry = async () => {
  const d = draft!;
  const er: Record<string, string> = {};
  if (!d.t.trim()) er.t = C.err.titleReq;
  if (!d.p) er.p = C.err.pwReq;
  if (d.w && d.w !== "https://" && !/^https:\/\//.test(d.w)) er.w = C.err.urlBad;
  d.errs = er;
  if (Object.keys(er).length) {
    render();
    $<HTMLElement>(`#ef-${Object.keys(er)[0]}`)?.focus();
    return;
  }
  d.saving = true;
  render();
  try {
    let folder = d.folder;
    if (!folder) folder = await vault.createFolder("Personal");
    const existing: EntryView | null = d._id === "new" ? null : vault.entries.get(d._id) ?? null;
    const id = await vault.saveEntry(existing, folder, { t: d.t.trim(), u: d.u, w: d.w === "https://" ? "" : d.w }, { p: d.p, n: d.n });
    S.dirty = false;
    draft = null;
    S.revealed.clear();
    toast(C.toast.saved);
    go(`/vault/${id}`);
  } catch (e) {
    d.saving = false;
    render();
    errorToast(e);
  }
};

/** Called on lock: no draft survives (A10). */
export function wipeDraft(): void {
  draft = null;
}
