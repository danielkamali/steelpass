// Folders, folder settings, sharing and "Shared with me" (routes /folders,
// /folders/:id, /folders/:id/share, /shared).
import { A, F, go, I, pageHead, render, route, S } from "../app";
import { C } from "../copy";
import { fingerprint } from "../crypto/directory";
import { $, av, bdg, esc, fieldErr, ic, when } from "../ui/dom";
import { closeM, confirmType, errorText, errorToast, listState, M, modal, needPasskey, openM, progress, renderModal, toast } from "../ui/ui";
import { vault, type FolderView, type Member } from "../vault";
import { notFound } from "./auth";
import { pendingBanner } from "./entries";

const roleB = (r: string) => bdg(r[0]!.toUpperCase() + r.slice(1), r === "owner" ? "so" : "ou", r === "owner" ? "key" : r === "editor" ? "edit" : "eye");
const sorted = () => [...vault.folders.values()].sort((a, b) => a.name.localeCompare(b.name));

// ---------------- /folders ----------------
route("/folders", {
  area: "member", name: "Folders", needs: "unlocked",
  view: () =>
    pageHead("Folders", "Folders decide who can see a password. Sharing is off until you share a folder with someone.", `<button class="btn bp" data-a="newFolder">${ic("plus")}${C.btn.newFolder}</button>`) +
    pendingBanner() +
    listState("folders", vault.folders.size ? "populated" : "empty", () =>
      `<div class="tbw"><table class="stack"><thead><tr><th>Folder</th><th>Your role</th><th>Passwords</th><th>People</th><th>Last change</th><th><span class="sr">Actions</span></th></tr></thead><tbody>${sorted()
        .map((f) => `<tr><td data-l="Folder"><a class="rowbtn row" href="/folders/${f.id}">${ic("folder")}${esc(f.name)}</a></td><td data-l="Your role">${roleB(f.role)}</td><td class="mono" data-l="Passwords">${vault.folderEntries(f.id).length}</td><td class="mono" data-l="People">${f.members}</td><td class="mu" data-l="Last change">${esc(when(f.lastActive))}</td><td class="ta-right nowrap" data-l=""><a class="btn bg sm" href="/folders/${f.id}">${ic("sliders", "s16")}Settings</a>${f.role === "owner" ? `<a class="btn bg sm" href="/folders/${f.id}/share">${ic("share", "s16")}Share</a>` : ""}</td></tr>`)
        .join("")}</tbody></table></div>`),
});

A.newFolder = () => openM({ t: "folder", v: "", err: "" });
M.folder = (m) => `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="nft" data-f="newFolder" novalidate><h2 id="nft" class="t20 b">${m.rename ? "Rename folder" : "Create folder"}</h2>
 <div><label class="lbl" for="nfn">Folder name</label><input id="nfn" class="inp ${m.err ? "err" : ""}" value="${esc(m.v)}" autofocus placeholder="For example: Procurement">${fieldErr("nfn", m.err as string)}</div>
 ${m.rename ? "" : `<p class="t12 mu">Only you can see it until you share it.</p>`}
 <div class="row wrap jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bp">${m.rename ? C.btn.rename : C.btn.newFolder}</button></div></form>`;
F.newFolder = async (f) => {
  const v = $<HTMLInputElement>("#nfn", f)!.value.trim();
  const m = modal!;
  m.v = v;
  m.err = v.length < 2 || v.length > 40 ? C.err.folderName : "";
  if (m.err) return renderModal();
  try {
    if (m.rename) {
      await vault.renameFolder(m.rename as string, v);
      closeM();
      toast(C.toast.renamed);
    } else {
      const id = await vault.createFolder(v);
      closeM();
      toast(C.toast.folderCreated);
      go(`/folders/${id}`);
    }
  } catch (e) {
    m.err = errorText(e);
    renderModal();
  }
};

// ---------------- /folders/:id ----------------
const memberCache = new Map<string, Member[]>();

route("/folders/:id", {
  area: "member", name: "Folder settings", needs: "unlocked",
  view: (id) => {
    const f = vault.folders.get(id!);
    if (!f) return notFound();
    const own = f.role === "owner";
    const ms = memberCache.get(f.id);
    return `<nav class="row t12 mu" aria-label="Breadcrumb"><a class="lk fw4" href="/folders">Folders</a>${ic("chev", "s16")}<span>${esc(f.name)}</span></nav>` +
      pageHead(f.name, `Created ${esc(when(f.created))} · key version ${f.keyVersion} · ${vault.folderEntries(f.id).length} passwords`,
        own ? `<button class="btn bs" data-a="renameFolder" data-x="${f.id}">${ic("edit")}${C.btn.rename}</button><a class="btn bp" href="/folders/${f.id}/share">${ic("share")}${C.btn.share}</a>` : "", `/folders/${f.id}`) +
      (f.pending && f.role !== "viewer" ? `<div class="note warn" role="status">${ic("alert")}<div class="col gap4"><p class="b">This folder needs a new key</p><p class="t12 mu">Someone who had access was removed. Rotating re-encrypts every password so nothing they cached opens new data.</p></div><button class="btn bp sm ml-auto" data-a="rotateNow" data-x="${f.id}">${ic("refresh")}Rotate key now</button></div>` : "") +
      (f.problem ? `<div class="note warn" role="alert">${ic("alert")}<p class="t12"><span class="b">This folder's key couldn't be verified.</span> ${esc(f.problem)}. Its passwords stay hidden.</p></div>` : "") +
      `<section class="card ovh"><h2 class="t16 b cardhead">People with access (${ms ? ms.length : f.members})</h2><div class="ovx"><table class="stack dense"><thead><tr><th>Person</th><th>Role</th><th><span class="sr">Actions</span></th></tr></thead><tbody>${(ms ?? [])
        .map((m) => {
          const p = vault.person(m.userId);
          const name = vault.name(m.userId);
          return `<tr><td data-l="Person"><span class="row gap10">${av(name)}<span class="col"><span class="b">${esc(name)}${m.userId === vault.me!.user.id ? " (you)" : ""}</span><span class="t12 mu mono">${esc(p?.email ?? "")}</span></span></span></td><td data-l="Role">${own && m.role !== "owner" ? `<label class="sr" for="fr-${m.userId}">Role for ${esc(name)}</label><select id="fr-${m.userId}" class="inp w130 h36" data-c="fRole" data-x="${f.id}" data-u="${m.userId}"><option ${m.role === "viewer" ? "selected" : ""} value="viewer">Viewer</option><option ${m.role === "editor" ? "selected" : ""} value="editor">Editor</option></select>` : roleB(m.role)}</td><td class="ta-right" data-l="">${own && m.role !== "owner" ? `<button class="btn bd sm" data-a="revokeMember" data-x="${f.id}" data-u="${m.userId}">${ic("ban", "s16")}${C.btn.revoke}</button>` : ""}</td></tr>`;
        }).join("") || `<tr><td colspan="3" class="mu">Loading…</td></tr>`}</tbody></table></div></section>
 ${own ? "" : `<div class="note">${ic("info")}<p class="t12">Only the folder owner can change roles or share. Ask ${esc(vault.name(f.ownerId))}.</p></div>`}`;
  },
  after: (id) => loadMembers(id!),
});

function loadMembers(id: string): void {
  if (memberCache.has(id) && S.screen.membersFor === id) return;
  S.screen.membersFor = id;
  vault.members(id).then((ms) => {
    memberCache.set(id, ms);
    render();
  }).catch(errorToast);
}

A.renameFolder = (t) => openM({ t: "folder", rename: t.dataset.x, v: vault.folders.get(t.dataset.x!)!.name, err: "" });
I.fRole = async (t) => {
  const f = t.dataset.x!, u = t.dataset.u!;
  try {
    await vault.setMemberRole(f, u, t.value as "editor" | "viewer");
    memberCache.delete(f);
    S.screen.membersFor = null;
    toast(`${vault.name(u)} is now ${t.value === "editor" ? "Editor" : "Viewer"}.`);
    render();
  } catch (e) {
    errorToast(e);
  }
};

/** Removing someone always rotates the folder key (A4, docs/protocol.md §5.8). */
A.revokeMember = (t) => {
  const f = vault.folders.get(t.dataset.x!)!, uid = t.dataset.u!, name = vault.name(uid);
  confirmType({
    title: `Remove ${name} from ${f.name}?`, body: `${esc(name)} loses access to ${vault.folderEntries(f.id).length} passwords. The folder key is rotated so anything cached on their devices can't be opened. They may already have seen or copied what was shared.`,
    phrase: name, cta: C.btn.revoke, icon: "ban", passkey: true, detail: f.name,
    then: async () => {
      await vault.stepUp();
      setTimeout(() => runRotation(f, [uid], name), 500);
    },
  });
};

A.rotateNow = (t) => {
  const f = vault.folders.get(t.dataset.x!)!;
  needPasskey("Rotate folder key", f.name, async () => {
    await vault.stepUp();
    setTimeout(() => runRotation(f, [], ""), 500);
  });
};

function runRotation(f: FolderView, remove: string[], who: string): void {
  const n = vault.folderEntries(f.id).length;
  const p = progress(remove.length ? "Removing access and rotating keys" : "Rotating keys", who ? `${who} · ${f.name}` : f.name,
    ["Creating a new folder key", `Re-encrypting ${n} passwords`, "Wrapping the key for remaining members", "Done"]);
  vault.rotate(f.id, remove, (i) => p.step(i)).then(() => {
    p.done();
    memberCache.delete(f.id);
    S.screen.membersFor = null;
    toast(remove.length ? C.toast.revoked : "Folder key rotated.");
    render();
  }).catch(p.fail);
}

// ---------------- /folders/:id/share ----------------
interface ShareState {
  fid: string;
  person: string;
  role: "editor" | "viewer";
  verified: boolean;
  err: string;
}
let sh: ShareState = { fid: "", person: "", role: "viewer", verified: false, err: "" };

route("/folders/:id/share", {
  area: "member", name: "Share folder", needs: "unlocked",
  view: (id) => {
    const f = vault.folders.get(id!);
    if (!f) return notFound();
    if (f.role !== "owner") return pageHead("Share folder", "", "", `/folders/${f.id}/share`) + `<div class="note">${ic("info")}<p class="t12">Only the folder owner can share. Ask ${esc(vault.name(f.ownerId))}.</p></div>`;
    if (sh.fid !== f.id) sh = { fid: f.id, person: "", role: "viewer", verified: false, err: "" };
    const ms = memberCache.get(f.id) ?? [];
    const memberIds = new Set(ms.map((m) => m.userId));
    const cand = [...vault.people.values()].filter((p) => !memberIds.has(p.id) && p.id !== vault.me!.user.id).sort((a, b) => (a.name || a.email).localeCompare(b.name || b.email));
    const p = sh.person ? vault.person(sh.person) : undefined;
    const fpr = p?.verified ? fingerprint(p.id, p.boxPk, p.signPk) : null;
    return `<nav class="row t12 mu" aria-label="Breadcrumb"><a class="lk fw4" href="/folders">Folders</a>${ic("chev", "s16")}<a class="lk fw4" href="/folders/${f.id}">${esc(f.name)}</a>${ic("chev", "s16")}<span>Share</span></nav>` +
      pageHead(`Share “${f.name}”`, "Choose a person and a role, then check their key fingerprint with them.", "", `/folders/${f.id}/share`) + `
 <div class="row wrap gap24 ai-start"><form class="card pad col gap18 shareform" data-f="share" novalidate>
  <div><label class="lbl" for="shp">Person</label><select id="shp" class="inp ${sh.err ? "err" : ""}" data-c="shPerson"><option value="">Choose a person</option>${cand.map((c) => `<option value="${c.id}" ${sh.person === c.id ? "selected" : ""} ${c.verified ? "" : "disabled"}>${esc(c.name || c.email)} · ${esc(c.email)}${c.verified ? "" : " (waiting for an Owner to verify)"}</option>`).join("")}</select>${fieldErr("shp", sh.err)}</div>
  <fieldset class="fs col gap8"><legend class="lbl">Role</legend>${([["viewer", "Viewer", "Can see and copy passwords."], ["editor", "Editor", "Can add, edit and delete passwords."]] as const)
    .map(([v, r, d]) => `<label class="row gap12 radiorow${sh.role === v ? " on" : ""}"><input type="radio" name="shr" value="${v}" ${sh.role === v ? "checked" : ""} data-c="shRole"><span class="col"><span class="b">${r}</span><span class="t12 mu">${d}</span></span></label>`).join("")}</fieldset>
  ${fpr ? `<div class="col gap10"><span class="b">${esc(p!.name || p!.email)}'s key fingerprint</span><p class="t12 mu">Ask them to open Security and read their fingerprint to you, in person or on a call. All 8 groups must match.</p>
   <div class="fpgrid mono b t16" aria-label="Fingerprint ${fpr.join(" ")}">${fpr.map((x) => `<span>${x}</span>`).join("")}</div>
   <label class="row gap12 h44"><input type="checkbox" class="chk" id="shv" data-c="shVerify" ${sh.verified ? "checked" : ""}>I verified this fingerprint</label></div>` : `<div class="note">${ic("key")}<p class="t12">Pick a person to see their key fingerprint.</p></div>`}
  <div class="row wrap gap12 jc-end"><a class="btn bs" href="/folders/${f.id}">${C.btn.cancel}</a><button class="btn bp" id="shgo" ${sh.verified && sh.person ? "" : "disabled"}>${ic("share")}${C.btn.share}</button></div></form>
 <aside class="card pad col gap12 shareside"><h2 class="t16 b">Already shared with</h2>${ms.map((m) => `<div class="row gap10">${av(vault.name(m.userId))}<span class="grow">${esc(vault.name(m.userId))}</span>${m.role === "owner" ? roleB(m.role) : `<button class="btn bd sm" data-a="revokeMember" data-x="${f.id}" data-u="${m.userId}" aria-label="Remove access for ${esc(vault.name(m.userId))}">${ic("ban", "s16")}Remove</button>`}</div>`).join("")}<p class="t12 mu">Removing someone rotates this folder's key.</p></aside></div>`;
  },
  after: (id) => {
    loadMembers(id!);
    // People verified since unlock (newly signed directory entries) appear here.
    if (S.screen.dirFor !== id) {
      S.screen.dirFor = id;
      vault.loadDirectory().then(render).catch(errorToast);
    }
  },
});

I.shPerson = (t) => {
  sh.person = t.value;
  sh.verified = false;
  sh.err = "";
  render();
};
I.shRole = (t) => {
  sh.role = t.value as ShareState["role"];
  render();
};
I.shVerify = (t) => {
  sh.verified = t.checked;
  $<HTMLButtonElement>("#shgo")!.disabled = !(t.checked && sh.person);
};
F.share = async () => {
  if (!sh.person) {
    sh.err = C.err.person;
    return render();
  }
  if (!sh.verified) return;
  const f = vault.folders.get(sh.fid)!;
  await vault.share(f.id, sh.person, sh.role);
  toast(`${C.toast.shared} ${vault.name(sh.person)} is a ${sh.role === "editor" ? "Editor" : "Viewer"}.`, "share");
  memberCache.delete(f.id);
  S.screen.membersFor = null;
  sh = { fid: "", person: "", role: "viewer", verified: false, err: "" };
  go(`/folders/${f.id}`);
};

// ---------------- /shared ----------------
route("/shared", {
  area: "member", name: "Shared with me", needs: "unlocked",
  view: () => {
    const fs = sorted().filter((f) => f.ownerId !== vault.me!.user.id);
    return pageHead("Shared with me", "Folders other people shared with you. Your role decides what you can change.") +
      listState("shared", fs.length ? "populated" : "empty", () =>
        `<div class="tbw"><table class="stack"><thead><tr><th>Folder</th><th>Shared by</th><th>Your role</th><th>Passwords</th><th>Since</th><th><span class="sr">Open</span></th></tr></thead><tbody>${fs
          .map((f) => `<tr><td data-l="Folder"><span class="row b">${ic("folder")}${esc(f.name)}</span></td><td data-l="Shared by"><span class="row gap10">${av(vault.name(f.ownerId))}${esc(vault.name(f.ownerId))}</span></td><td data-l="Your role">${roleB(f.role)}</td><td class="mono" data-l="Passwords">${vault.folderEntries(f.id).length}</td><td class="mu" data-l="Since">${esc(when(f.created))}</td><td class="ta-right" data-l=""><a class="btn bg sm" href="/vault" data-a="chip" data-x="${f.id}">Open${ic("chev", "s16")}</a></td></tr>`)
          .join("")}</tbody></table></div>`);
  },
});

