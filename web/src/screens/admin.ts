// Management for admins and owners (routes /admin/*). Everything here is
// metadata. No route can return a vault's contents (A2).
import { ApiError, b64, post, unb64 } from "../api";
import { A, F, go, I, load, navFor, pageHead, reload, render, route, S } from "../app";
import { C } from "../copy";
import { inviteFragment, newBindingKey, sealBindingKey } from "../crypto/invite";
import { wipe } from "../crypto/sodium";
import { $, ago, av, bdg, esc, fieldErr, fmtTime, ic, rb, when } from "../ui/dom";
import { closeM, confirmType, copyText, errorText, errorToast, listState, M, modal, needPasskey, openM, renderModal, toast, type ListState } from "../ui/ui";
import { vault } from "../vault";
import { notFound } from "./auth";

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

// ---------------- navigation ----------------
const mgmtNav = (cur: string): string => {
  const own = vault.me?.user.role === "owner";
  const counts = (S.data["nav"] ?? {}) as Json;
  const a: [string, string, string][] = [["/admin", "grid", "Dashboard"], ["/admin/users", "users", "Users"], ["/admin/invites", "mail", "Invites"], ["/admin/devices", "laptop", "Devices"], ["/admin/folders", "folder", "Folders"], ["/admin/audit", "list", "Audit log"], ["/admin/health", "db", "Backups and health"]];
  const o: [string, string, string][] = [["/owner/admins", "key", "Admins and roles"], ["/owner/approvals", "check", "Approvals"], ["/owner/recovery", "split", "Recovery"], ["/owner/policy", "sliders", "Organization policy"], ["/owner/transfer", "swap", "Transfer ownership"], ["/owner/lockdown", "stop", "Emergency lockdown"], ["/owner/danger", "alert", "Danger zone"]];
  const item = ([p, i, l]: [string, string, string], locked: boolean) => {
    const c = p === "/owner/approvals" ? counts.approvalsWaiting : undefined;
    return `<a class="nv${locked ? " lko" : ""}" href="${p}" ${cur === p || (p !== "/admin" && cur.startsWith(p + "/")) ? 'aria-current="page"' : ""} ${locked ? 'aria-disabled="true" title="Owner only"' : ""}>${ic(i)}${l}${locked ? `<span class="ct">${ic("lock", "s16")}<span class="sr">Owner only</span></span>` : c ? `<span class="ct">${c}</span>` : ""}</a>`;
  };
  return a.map((x) => item(x, false)).join("") + `<div class="navh">Owner only</div>` + o.map((x) => item(x, !own)).join("") +
    `<div class="grow"></div><button class="nv nvbtn" data-a="lockNow">${ic("lock")}${C.btn.lockNow}</button><button class="nv hide-s nvbtn" data-a="signout">${ic("logout")}${C.btn.signout}</button>`;
};
navFor.admin = mgmtNav;
navFor.owner = mgmtNav;

// ---------------- shared bits ----------------
export const tile = (lbl: string, val: string, sub: string, alert = false): string =>
  `<div class="tile${alert ? " alert" : ""}"><span class="t12 mu row gap6">${alert ? ic("alert", "s16 red") : ""}${esc(lbl)}</span><span class="big">${val}</span><span class="t12">${sub}</span></div>`;

const STATUS: Record<string, [string, string, string]> = {
  active: ["Active", "so", "check"], locked: ["Locked", "re", "lock"], suspended: ["Suspended", "re", "pause"],
  setup_incomplete: ["Setting up", "ou", "clock"], removed: ["Removed", "da", "x"],
};
export const statusB = (p: Json): string => {
  const k = p.locked && p.status === "active" ? "locked" : p.status;
  const [t, c, i] = STATUS[k] ?? [k, "ou", "info"];
  return bdg(t, c, i);
};

const HEALTH: Record<string, [string, string, string]> = {
  healthy: ["Healthy", "so", "check"], new: ["New", "ou", "plus"], "not-seen-60d": ["Not seen 60+ days", "da", "clock"], revoked: ["Revoked", "da", "ban"],
};
const healthB = (h: string) => {
  const [t, c, i] = HEALTH[h] ?? [h, "ou", "info"];
  return bdg(t, c, i);
};

/** Names of everyone, from the admin user list (covers people not in the directory). */
function names(): Map<string, Json> {
  const u = load<Json>("users", "/api/admin/users");
  return new Map(((u.d?.people as Json[]) ?? []).map((p) => [p.id, p]));
}
const nameOf = (id: string) => names().get(id)?.name || names().get(id)?.email || vault.name(id);

const secureCopy = (n: number) => n.toLocaleString("en-US");

// ---------------- /admin ----------------
route("/admin", {
  area: "admin", name: "Management dashboard", needs: "unlocked",
  view: () => {
    const { st, d } = load<Json>("dash", "/api/admin/dashboard");
    S.data["nav"] = d ?? S.data["nav"];
    const own = vault.me?.user.role === "owner";
    const head = pageHead("Dashboard", "", `<span class="t12 mu">Updated ${esc(new Date().toTimeString().slice(0, 5))}</span>${own && d ? `<a class="btn bs" href="/owner/approvals">${ic("check")}${d.approvalsWaiting} approvals waiting</a>` : ""}`);
    if (st !== "populated") return head + listState("users", st as ListState, () => "");
    const avg = Math.max(1, Math.round(d.failed14d / 14));
    const lv = d.lastVerify;
    const att: [string, string, string, string, string, string][] = [];
    if (d.invitesSoon) att.push(["clock", "ou", `${d.invitesSoon} invite${d.invitesSoon > 1 ? "s" : ""} expire within a day`, "Send a new link if they haven't joined yet.", "/admin/invites", "Review"]);
    if (d.devicesStale) att.push(["laptop", "da", `${d.devicesStale} device${d.devicesStale > 1 ? "s" : ""} not seen in 60 days`, "Revoke devices nobody uses.", "/admin/devices", "Review"]);
    if (d.onePasskey) att.push(["key", "re", `${d.onePasskey} ${d.onePasskey > 1 ? "people have" : "person has"} fewer than two passkeys`, "They can't finish setup until they add a backup.", "/admin/users", "View"]);
    if (d.rotationPending) att.push(["refresh", "re", `${d.rotationPending} folder${d.rotationPending > 1 ? "s" : ""} wait for a key rotation`, "A member with access must open the folder to finish it.", "/admin/folders", "View"]);
    if (!d.lastBackup.at) att.push(["db", "re", "No backup yet", "Set up the backup command and timer.", "/admin/health", "Details"]);
    return head + transferOffer() + `
 <div class="g6">${tile("People", String(d.people), '<span class="mu">of 50 seats</span>')}${tile("Enrolled devices", String(d.devices), `<span class="mu">${d.devicesStale ? `${d.devicesStale} need a look` : "all seen recently"}</span>`)}${tile("Pending invites", String(d.pendingInvites), `<span class="mu">${d.invitesSoon} expire within a day</span>`)}${tile("Failed sign-ins (24 h)", String(d.failed24h), d.failed24h > 2 * avg ? `<span class="b">Above normal (average ${avg})</span>` : `<span class="mu">average ${avg} a day</span>`, d.failed24h > 2 * avg)}${tile("Last backup", d.lastBackup.at ? esc(new Date(d.lastBackup.at * 1000).toTimeString().slice(0, 5)) : "None", d.lastBackup.at ? `<span class="row">${ic("check", "s16")}${esc(when(d.lastBackup.at))}</span>` : '<span class="b">Not set up yet</span>', !d.lastBackup.at)}${tile("Audit chain", lv ? (lv.result === "ok" ? "Verified" : "Broken") : "–", lv ? `<span class="mu">${esc(fmtTime(lv.at))} · ${esc(lv.events)} events</span>` : '<span class="mu">Run Verify now in the audit log</span>', lv ? lv.result !== "ok" : false)}</div>
 <div class="row wrap gap24 ai-start">
  <section class="card pad col gap14 chartcard"><div class="row sp wrap"><h2 class="t16 b">Sign-ins, last 14 days</h2><span class="row t12 mu gap14"><span class="row"><span class="key-ok"></span>Successful</span><span class="row"><span class="key-fail"></span>Failed (count above bar)</span></span></div>
   <div class="chart" role="img" aria-label="Sign-ins per day for the last 14 days">${(d.signins as Json[]).map((x) => `<div class="col chartcol"><span class="t12 mono b ta-center">${x.fail || ""}</span><div class="barfail" data-h="${x.fail * 4}"></div><div class="barok" data-h="${Math.round((x.ok / Math.max(1, ...d.signins.map((y: Json) => y.ok))) * 120)}"></div></div>`).join("")}</div>
   <div class="chartdays t12 mu mono">${(d.signins as Json[]).map((x) => `<span class="ta-center">${new Date(x.day * 1000).getDate()}</span>`).join("")}</div></section>
  <section class="card ovh attncard"><div class="row sp cardhead2"><h2 class="t16 b">Needs attention</h2><span class="t12 mu">${att.length} item${att.length === 1 ? "" : "s"}</span></div>${att.map(([i, k, t, dd, h, a]) => `<div class="row gap12 sessrow"><span class="bdg ${k} bdgsq">${ic(i)}</span><span class="col grow"><span class="b">${esc(t)}</span><span class="t12 mu">${esc(dd)}</span></span><a class="btn bg sm" href="${h}">${a}</a></div>`).join("") || '<p class="t12 mu pad16">Nothing needs attention.</p>'}</section></div>
 <section class="card ovh"><div class="row sp cardhead2"><h2 class="t16 b">Recent activity</h2><a class="lk t12" href="/admin/audit">Open audit log</a></div><div class="ovx"><table class="stack dense"><thead><tr><th>Time</th><th>Who</th><th>What</th><th>Network</th></tr></thead><tbody>${(d.recent as Json[]).map((a) => `<tr><td class="mono t12" data-l="Time">${esc(fmtTime(a.at).slice(7))}</td><td data-l="Who">${esc(a.actor)}</td><td data-l="What"><span class="mono t12">${esc(a.action)}</span></td><td class="mu" data-l="Network">${esc(a.network)}</td></tr>`).join("")}</tbody></table></div></section>`;
  },
  after: () => {
    // Bar heights are set through the CSSOM: the CSP allows no inline styles.
    document.querySelectorAll<HTMLElement>(".chart [data-h]").forEach((el) => {
      const h = Number(el.dataset.h);
      el.style.height = `${h}px`;
      if (h === 0 && el.classList.contains("barfail")) el.hidden = true;
    });
  },
});

// ---------------- /admin/users ----------------
const uf = { q: "", role: "all", status: "all" };

const usersTable = (people: Json[]): string => {
  const q = uf.q.toLowerCase();
  const rows = people.filter((p) => (!q || `${p.name} ${p.email}`.toLowerCase().includes(q)) && (uf.role === "all" || p.role === uf.role) && (uf.status === "all" || (uf.status === "locked" ? p.locked : p.status === uf.status)));
  if (!rows.length) return `<div class="card pad col ai-center ta-center gap8"><p class="b">${C.empty.users[0]}</p><p class="t12 mu">${C.empty.users[1]}</p><button class="btn bs sm" data-a="clearUsers">Clear filters</button></div>`;
  return `<div class="tbw"><table class="stack dense"><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Passkeys</th><th>Devices</th><th>Last seen</th></tr></thead><tbody>${rows
    .map((p) => `<tr><td data-l="Name"><span class="row gap10">${av(p.name || p.email)}<a class="rowbtn" href="/admin/users/${p.id}">${esc(p.name || p.email)}</a></span></td><td class="mono t12" data-l="Email">${esc(p.email)}</td><td data-l="Role">${rb(p.role)}</td><td data-l="Status">${statusB(p)}</td><td data-l="Passkeys">${p.passkeys < 2 ? bdg(`${p.passkeys} · below minimum`, "re", "key") : `<span class="mono">${p.passkeys}</span>`}</td><td class="mono" data-l="Devices">${p.devices}</td><td class="mu" data-l="Last seen">${esc(ago(p.lastSeenAt))}</td></tr>`)
    .join("")}</tbody></table></div><p class="t12 mu">${rows.length} of ${people.length} people</p>`;
};

route("/admin/users", {
  area: "admin", name: "Users", needs: "unlocked",
  after: () => {
    // Owners verify newcomers' keys (invite MAC) whenever they open Users.
    if (vault.me?.user.role === "owner" && !S.data["dirChecked"]) {
      S.data["dirChecked"] = true;
      void vault.refreshDirectory().catch(() => {});
    }
  },
  view: () => {
    const { st, d } = load<Json>("users", "/api/admin/users");
    const people = (d?.people as Json[]) ?? [];
    const sub = d ? `${people.length} people · ${people.filter((p) => p.role === "owner").length} Owners · ${people.filter((p) => p.role === "admin").length} Admins` : "";
    return pageHead("Users", sub, `<button class="btn bp" data-a="invite">${ic("plus")}${C.btn.inviteUser}</button>`) + (st !== "populated" ? listState("users", st as ListState, () => "") : `
 <div class="row wrap gap12"><div class="fw grow mw220"><span class="inl">${ic("search")}</span><label class="sr" for="uq">Search people</label><input id="uq" class="inp pl" type="search" placeholder="Search name or email" value="${esc(uf.q)}" data-i="uq"></div>
 <label class="sr" for="ur">Role</label><select id="ur" class="inp w150" data-c="ur">${[["all", "All roles"], ["owner", "Owner"], ["admin", "Admin"], ["member", "Member"]].map(([v, l]) => `<option value="${v}" ${uf.role === v ? "selected" : ""}>${l}</option>`).join("")}</select>
 <label class="sr" for="us">Status</label><select id="us" class="inp w160" data-c="us">${[["all", "All statuses"], ["active", "Active"], ["locked", "Locked"], ["suspended", "Suspended"], ["setup_incomplete", "Setting up"]].map(([v, l]) => `<option value="${v}" ${uf.status === v ? "selected" : ""}>${l}</option>`).join("")}</select></div>
 <div id="urows" class="col gap8">${usersTable(people)}</div>`);
  },
});
const refreshUsers = () => {
  const el = $("#urows");
  if (el) el.innerHTML = usersTable(((S.data["users"] as Json)?.people as Json[]) ?? []);
};
I.uq = (t) => ((uf.q = t.value), refreshUsers());
I.ur = (t) => ((uf.role = t.value), refreshUsers());
I.us = (t) => ((uf.status = t.value), refreshUsers());
A.clearUsers = () => {
  Object.assign(uf, { q: "", role: "all", status: "all" });
  render();
};

// ---------------- invite dialog ----------------
// The binding key is made here, sealed to every owner's verified key, and
// put only in the link fragment (docs/protocol.md §4).
A.invite = () => openM({ t: "invite", email: "", exp: "24h", err: "", link: null, replaces: "" });

M.invite = (m) => {
  if (m.link)
    return `<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="ivt2"><div class="row gap10"><span class="av av28 inv">${ic("check", "s16")}</span><h2 id="ivt2" class="t20 b">Invite link ready</h2></div>
 <p class="mu">Send it to <span class="mono b c-text">${esc(m.email)}</span> through a channel you trust. It works once and is shown only now.</p>
 <div class="row gap8 codebox"><span class="mono t12 grow breakall linkpad">${esc(m.link)}</span><button class="btn bs m4" data-a="copyLink" autofocus>${ic("copy")}${C.btn.copy}</button></div>
 <div class="row sp"><span class="row t12">${ic("clock", "s16")}Expires in</span><span class="mono b t16">${esc(m.left)}</span></div>
 <dl class="kv t12 kv120"><dt>Role</dt><dd>Member</dd></dl>
 <div class="row wrap jc-end gap12"><a class="btn bs" href="/admin/invites" data-a="close">Open invites</a><button class="btn bp" data-a="close">${C.btn.done}</button></div></div>`;
  return `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="ivt" data-f="invite" novalidate><h2 id="ivt" class="t20 b">${m.replaces ? "New invite link" : "Invite user"}</h2>
 <div><label class="lbl" for="ive">Work email</label><input id="ive" class="inp mono ${m.err ? "err" : ""}" type="email" value="${esc(m.email)}" ${m.replaces ? "readonly" : "autofocus"} placeholder="name@${esc(vault.me?.emailDomain ?? "")}">${fieldErr("ive", m.err as string)}</div>
 <fieldset class="fs col gap8"><legend class="lbl">Role</legend><label class="row gap12 radiorow on"><input type="radio" name="ivr" checked><span class="col"><span class="b">Member</span><span class="t12 mu">Own vault. Can be added to shared folders.</span></span></label><label class="row gap12 radiorow dim"><input type="radio" name="ivr" disabled><span class="col"><span class="b row">Admin ${ic("lock", "s16")}</span><span class="t12">Owners appoint admins from Admins and roles, after someone joins.</span></span></label></fieldset>
 <div><label class="lbl" for="ivx">Link expires after</label><select id="ivx" class="inp">${[["24h", "24 hours"], ["72h", "72 hours"], ["168h", "7 days"]].map(([v, l]) => `<option value="${v}" ${m.exp === v ? "selected" : ""}>${l}</option>`).join("")}</select><p class="help">The organization policy caps how long links may last.</p></div>
 <div class="row wrap jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bp" ${m.busy ? "disabled" : ""}>${C.btn.createLink}</button></div></form>`;
};

F.invite = async (f) => {
  const m = modal!;
  const email = $<HTMLInputElement>("#ive", f)!.value.trim().toLowerCase();
  m.email = email;
  m.exp = $<HTMLSelectElement>("#ivx", f)!.value;
  const dom = vault.me?.emailDomain ?? "";
  m.err = /^[a-z0-9._-]+@[a-z0-9.-]+$/.test(email) && email.endsWith("@" + dom) ? "" : `Enter a work email ending in @${dom}.`;
  if (m.err) return renderModal();
  m.busy = true;
  renderModal();
  const bk = newBindingKey();
  try {
    await vault.loadDirectory();
    const owners = [...vault.people.values()].filter((p) => p.role === "owner");
    if (owners.some((o) => !o.verified)) throw new Error("An Owner's keys aren't verified yet. Try again after both Owners have unlocked once.");
    const sealedBk = Object.fromEntries(owners.map((o) => [o.id, b64(sealBindingKey(bk, o.boxPk))]));
    const r = await post<{ id: string; token: string }>("/api/admin/invites", { email, expiry: m.exp, sealedBk, ...(m.replaces ? { replaces: m.replaces } : {}) });
    m.link = `${vault.me!.publicOrigin}/i#${inviteFragment(r.token, bk, vault.genesis!)}`;
    m.left = { "24h": "24 h", "72h": "72 h", "168h": "7 days" }[m.exp as string];
    toast(m.replaces ? C.toast.inviteResent : "Invite link created.", "mail");
    delete S.data["invites"];
    delete S.data["users"];
  } catch (e) {
    m.err = e instanceof ApiError ? (e.code === "email_duplicate" ? C.err.emailDup : e.code === "expiry_invalid" ? "The organization policy doesn't allow links that long." : errorText(e)) : e instanceof Error ? e.message : errorText(e);
  } finally {
    wipe(bk);
    m.busy = false;
    renderModal();
  }
};

A.copyLink = () => copyText(String(modal?.link ?? ""), "link");

// ---------------- /admin/users/:id ----------------
route("/admin/users/:id", {
  area: "admin", name: "User detail", needs: "unlocked",
  view: (id) => {
    const { st, d } = load<Json>(`user:${id}`, `/api/admin/users/${id}`);
    if (st === "error") return notFound();
    if (st === "loading") return pageHead("User", "", "", `/admin/users/${id}`) + listState("users", "loading", () => "");
    const p = d.person;
    const me = vault.me!;
    const canRole = me.user.role === "owner" && p.role !== "owner" && p.status === "active";
    const pending = ((S.data["approvalsPending"] as Json)?.requests as Json[] | undefined)?.some((a) => a.params.userId === p.id);
    const targetable = p.role !== "owner" && (p.role !== "admin" || me.user.role === "owner") && p.id !== me.user.id && p.status !== "removed";
    return `<nav class="row t12 mu" aria-label="Breadcrumb"><a class="lk fw4" href="/admin/users">Users</a>${ic("chev", "s16")}<span>${esc(p.name || p.email)}</span></nav>` +
      pageHead(p.name || p.email, `<span class="mono">${esc(p.email)}</span>${p.title ? ` · ${esc(p.title)}` : ""}`, `${rb(p.role)}${statusB(p)}`, `/admin/users/${p.id}`) + `
 <section class="card pad row wrap gap24 ai-start">${av(p.name || p.email, 64)}
  <dl class="kv grow kvflex"><dt>Last seen</dt><dd>${esc(ago(p.lastSeenAt))}${p.lastNetwork ? ` · <span class="b">${esc(p.lastNetwork)}</span>` : ""}</dd><dt>Passkeys</dt><dd>${p.passkeys} registered${p.passkeys < 2 ? " · " + bdg("Below minimum", "re", "key") : ""} <span class="t12 mu">(details stay on their devices)</span></dd><dt>Shared folders</dt><dd>${(d.folders as string[]).map(esc).join(", ") || "None"}</dd><dt>Joined</dt><dd>${esc(when(p.createdAt))}</dd></dl>
  <div class="col gap6 rolebox"><label class="lbl m0" for="prole">Role</label><div class="row gap8"><select id="prole" class="inp" ${canRole && !pending ? "" : "disabled"}>${p.role === "owner" ? "<option selected>Owner</option>" : ["member", "admin"].map((r) => `<option value="${r}" ${p.role === r ? "selected" : ""}>${r === "admin" ? "Admin" : "Member"}</option>`).join("")}</select><button class="btn bs" data-a="roleSave" data-x="${p.id}" ${canRole && !pending ? "" : "disabled"}>${C.btn.changeRole}</button></div><p class="help">${p.role === "owner" ? "Owners change through Transfer ownership." : pending ? "A request for this person is waiting for approval." : me.user.role === "owner" ? "Needs your passkey and the other Owner's approval." : "Only Owners can appoint or remove admins."}</p></div></section>
 <div class="row wrap gap12"><button class="btn bs" data-a="forceOut" data-x="${p.id}" ${targetable ? "" : "disabled"}>${ic("logout")}${C.btn.forceOut}</button><button class="btn bd" data-a="suspend" data-x="${p.id}" ${targetable && p.status === "active" ? "" : "disabled"}>${ic("pause")}${C.btn.suspend}</button><button class="btn bd" data-a="revokeAll" data-x="${p.id}" ${targetable && (d.devices as Json[]).some((x) => !x.revokedAt) ? "" : "disabled"}>${ic("laptop")}${C.btn.revokeAll}</button><button class="btn bd" data-a="removeUser" data-x="${p.id}" ${targetable && p.role === "member" ? "" : `disabled title="${p.role === "admin" ? "Remove the Admin role first" : "Not allowed here"}"`}>${ic("trash")}${C.btn.removeUser}</button></div>
 <div class="g3 ai-start">
  <section class="card ovh"><h2 class="t16 b cardhead2">Devices (${(d.devices as Json[]).length})</h2>${(d.devices as Json[]).map((x) => `<div class="row gap12 sessrow">${ic(/iOS|Android/.test(x.platform) ? "phone" : "laptop")}<span class="col grow"><span class="b">${esc(x.name)}</span><span class="t12 mu">${esc(x.platform)} · ${esc(ago(x.lastSeenAt))}</span></span>${healthB(x.health)}</div>`).join("") || '<p class="t12 mu pad16">No devices enrolled.</p>'}</section>
  <section class="card ovh"><h2 class="t16 b cardhead2">Active sessions</h2>${(d.sessions as Json[]).map((x) => `<div class="row gap12 sessrow">${ic("laptop")}<span class="col grow"><span class="b">${esc(x.client || "Browser")}</span><span class="t12 mu">${esc(x.network)} · started ${esc(when(x.startedAt))}</span></span></div>`).join("") || '<p class="t12 mu pad16">No active sessions.</p>'}</section>
  <section class="card ovh"><div class="row sp cardhead2"><h2 class="t16 b">Recent activity</h2><a class="lk t12" href="/admin/audit">Audit log</a></div><div class="ovx"><table class="dense"><tbody>${(d.recent as Json[]).map((a) => `<tr><td class="mono t12 mu">${esc(fmtTime(a.at))}</td><td class="mono t12">${esc(a.action)}</td></tr>`).join("") || '<tr><td class="t12 mu">No activity.</td></tr>'}</tbody></table></div></section></div>`;
  },
  after: () => {
    if (vault.me?.user.role === "owner") load<Json>("approvalsPending", "/api/owner/approvals?status=pending");
  },
});

const person = (id: string): Json => (S.data[`user:${id}`] as Json)?.person ?? { id, name: nameOf(id), email: "" };
const pname = (p: Json) => p.name || p.email;
const afterUserChange = (id: string) => {
  delete S.data[`user:${id}`];
  delete S.data["users"];
  render();
};

A.roleSave = (t) => {
  const p = person(t.dataset.x!);
  const to = $<HTMLSelectElement>("#prole")!.value;
  if (to === p.role) return void toast("Role unchanged.", "info");
  openM({ t: "reason", title: to === "admin" ? `Appoint ${pname(p)} as Admin` : `Remove ${pname(p)} as Admin`, id: p.id, to, err: "" });
};

M.reason = (m) => `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="rst" data-f="reasonGo" novalidate><h2 id="rst" class="t20 b">${esc(m.title)}</h2><div><label class="lbl" for="rsw">Reason, for the approver</label><textarea id="rsw" class="inp ${m.err ? "err" : ""}" rows="3" autofocus></textarea>${fieldErr("rsw", m.err as string)}</div><div class="note">${ic("info")}<p class="t12">Another Owner must approve within 24 hours. Until then nothing changes.</p></div><div class="row wrap jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bp">${ic("key")}${C.btn.sendApproval}</button></div></form>`;

F.reasonGo = (f) => {
  const m = modal!;
  const why = $<HTMLTextAreaElement>("#rsw", f)!.value.trim();
  if (!why) {
    m.err = C.err.reason;
    return renderModal();
  }
  const id = m.id as string, appoint = m.to === "admin";
  closeM();
  needPasskey(m.title as string, "Another Owner approves next", async () => {
    const action = appoint ? "request.appoint" : "request.remove_admin";
    await post(`/api/owner/admins/${appoint ? "appoint" : "remove"}`, { userId: id, reason: why, passkey: await vault.actionProof(action, { userId: id }) });
    toast(appoint ? C.toast.adminAppointed : C.toast.adminRemoved, "key");
    delete S.data["approvalsPending"];
    afterUserChange(id);
  });
};

const boundAction = (path: string, action: string, id: string, label: string, toastMsg: string, extra: Json = {}) =>
  needPasskey(label, "", async () => {
    await post(path, { ...extra, passkey: await vault.actionProof(action, action.startsWith("request.") ? { userId: id } : { id }) });
    toast(toastMsg, "check");
    afterUserChange(id);
  });

A.forceOut = (t) => {
  const p = person(t.dataset.x!);
  needPasskey(`Force sign-out for ${pname(p)}`, "Ends all their sessions now", async () => {
    await post(`/api/admin/users/${p.id}/force-signout`, { passkey: await vault.actionProof("user.force_signout", { id: p.id }) });
    toast(C.toast.forcedOut, "logout");
    afterUserChange(p.id);
  });
};
A.suspend = (t) => {
  const p = person(t.dataset.x!);
  confirmType({
    title: `Suspend ${pname(p)}?`, body: `${esc(pname(p))} can't sign in until reactivated. Their folders and passwords stay as they are, and no keys rotate.`, phrase: pname(p), cta: C.btn.suspend, icon: "pause",
    then: () => boundAction(`/api/admin/users/${p.id}/suspend`, "user.suspend", p.id, C.btn.suspend, C.toast.userSuspended),
  });
};
A.revokeAll = (t) => {
  const p = person(t.dataset.x!);
  const n = ((S.data[`user:${p.id}`] as Json).devices as Json[]).filter((d) => !d.revokedAt).length;
  confirmType({
    title: `Revoke all of ${pname(p)}'s devices?`, body: `${n} device certificates are revoked and their sessions end. ${esc(pname(p))} needs to be enrolled again to sign in. <span class="b">This goes to an Owner for approval first.</span>`, phrase: pname(p), cta: C.btn.revokeAll, icon: "laptop",
    then: () => boundAction(`/api/admin/users/${p.id}/revoke-devices`, "request.revoke_all", p.id, C.btn.revokeAll, C.toast.requestSent, { reason: "Revoke all devices" }),
  });
};
A.removeUser = (t) => {
  const p = person(t.dataset.x!);
  const fs = (S.data[`user:${p.id}`] as Json).folders as string[];
  confirmType({
    title: `Remove ${pname(p)}?`, body: `Deletes their account and personal vault. ${fs.length ? `They are removed from ${fs.length} folder${fs.length > 1 ? "s" : ""} (${fs.map(esc).join(", ")}) and <span class="b">those folders wait for a key rotation</span>, which the next member to open them finishes. They may already have seen what was shared.` : "They have no shared folders."} This can't be undone.`,
    phrase: pname(p), cta: C.btn.removeUser, icon: "trash",
    then: () => needPasskey(C.btn.removeUser, pname(p), async () => {
      const r = await post<Json>(`/api/admin/users/${p.id}/remove`, { passkey: await vault.actionProof("user.remove", { id: p.id }) });
      toast(r.foldersPendingRotation?.length ? `User removed. ${r.foldersPendingRotation.length} folder${r.foldersPendingRotation.length > 1 ? "s wait" : " waits"} for key rotation.` : "User removed.", "trash");
      delete S.data["users"];
      setTimeout(() => go("/admin/users"), 500);
    }),
  });
};

// ---------------- /admin/invites ----------------
const INV: Record<string, [string, string, string]> = { pending: ["Pending", "ou", "clock"], soon: ["Expires soon", "re", "clock"], expired: ["Expired", "da", "x"], used: ["Used", "so", "check"], revoked: ["Revoked", "re", "ban"] };
let invf = "all";

route("/admin/invites", {
  area: "admin", name: "Invites", needs: "unlocked",
  view: () => {
    const { st, d } = load<Json>("invites", "/api/admin/invites");
    const rows = ((d?.invites as Json[]) ?? []).filter((i) => invf === "all" || (invf === "pending" ? i.status === "pending" || i.status === "soon" : i.status === invf));
    const ls: ListState = st !== "populated" ? (st as ListState) : rows.length ? "populated" : "empty";
    return pageHead("Invites", "Single-use links from the last 30 days.", `<button class="btn bp" data-a="invite">${ic("plus")}${C.btn.inviteUser}</button>`) +
      `<div class="seg as-start" role="group" aria-label="Filter invites">${[["all", "All"], ["pending", "Pending"], ["used", "Used"], ["expired", "Expired"]].map(([v, l]) => `<button class="btn" data-a="invf" data-x="${v}" aria-pressed="${invf === v}">${l}</button>`).join("")}</div>` +
      listState("invites", ls, () => `<div class="tbw"><table class="stack"><thead><tr><th>Email</th><th>Role</th><th>Status</th><th>Invited by</th><th>Created</th><th>Expiry or outcome</th><th><span class="sr">Actions</span></th></tr></thead><tbody>${rows
        .map((i) => {
          const [t, c, icn] = INV[i.status] ?? [i.status, "ou", "info"];
          const outcome = i.usedAt ? `Used ${fmtTime(i.usedAt)}` : i.revokedAt ? `Revoked ${fmtTime(i.revokedAt)}` : i.status === "expired" ? `Expired ${fmtTime(i.expiresAt)}` : `${Math.max(0, Math.round((i.expiresAt - Date.now() / 1000) / 3600))} h left`;
          const open = i.status === "pending" || i.status === "soon";
          return `<tr><td class="mono t12" data-l="Email">${esc(i.email)}</td><td data-l="Role">${rb("member")}</td><td data-l="Status">${bdg(t, c, icn)}</td><td data-l="Invited by">${esc(nameOf(i.createdBy))}</td><td class="mu" data-l="Created">${esc(when(i.createdAt))}</td><td class="mono t12" data-l="Expiry or outcome">${esc(outcome)}</td><td class="ta-right nowrap" data-l="">${open || i.status === "expired" || i.status === "revoked" ? `<button class="btn bg sm" data-a="resend" data-x="${i.id}" data-e="${esc(i.email)}" data-open="${open}">${ic("refresh", "s16")}${C.btn.resend}</button>` : ""}${open ? `<button class="btn bd sm" data-a="revokeInv" data-x="${i.id}" data-e="${esc(i.email)}">${ic("ban", "s16")}${C.btn.revokeInvite}</button>` : ""}</td></tr>`;
        }).join("")}</tbody></table></div>`);
  },
});
A.invf = (t) => {
  invf = t.dataset.x!;
  render();
};
A.resend = (t) => openM({ t: "invite", email: t.dataset.e, exp: "24h", err: "", link: null, replaces: t.dataset.open === "true" ? t.dataset.x : "" });
A.revokeInv = (t) =>
  confirmType({
    title: "Revoke this invite?", body: `The link sent to ${esc(t.dataset.e)} stops working now. You can invite them again later.`, phrase: t.dataset.e!, cta: C.btn.revokeInvite, icon: "ban",
    then: async () => {
      await post(`/api/admin/invites/${t.dataset.x}/revoke`);
      toast(C.toast.inviteRevoked, "ban");
      reload("invites");
    },
  });

// ---------------- /admin/devices ----------------
route("/admin/devices", {
  area: "admin", name: "Devices", needs: "unlocked",
  view: () => {
    const { st, d } = load<Json>("devices", "/api/admin/devices");
    const devs = (d?.devices as Json[]) ?? [];
    const active = devs.filter((x) => !x.revokedAt).length;
    return pageHead("Devices", d ? `${active} enrolled · checked at every sign-in` : "", `<button class="btn bp" data-a="enroll">${ic("plus")}${C.btn.enroll}</button>`) +
      listState("devices", st !== "populated" ? (st as ListState) : devs.length ? "populated" : "empty", () => `<div class="tbw"><table class="stack dense"><thead><tr><th>Owner</th><th>Device</th><th>Platform</th><th>Enrolled</th><th>Last seen</th><th>Health</th><th><span class="sr">Actions</span></th></tr></thead><tbody>${devs
        .map((x) => `<tr><td data-l="Owner"><span class="row gap10">${av(nameOf(x.ownerId))}${esc(nameOf(x.ownerId))}</span></td><td data-l="Device"><span class="row b">${ic(/iOS|Android/.test(x.platform) ? "phone" : "laptop")}${esc(x.name)}</span></td><td class="t12" data-l="Platform">${esc(x.platform)}</td><td class="mu" data-l="Enrolled">${esc(when(x.enrolledAt))}</td><td data-l="Last seen">${esc(ago(x.lastSeenAt))}</td><td data-l="Health">${healthB(x.health)}</td><td class="ta-right" data-l="">${x.revokedAt ? "" : `<button class="btn bd sm" data-a="revokeDev" data-x="${x.id}" data-n="${esc(x.name)}">${ic("ban", "s16")}${C.btn.revokeDevice}</button>`}</td></tr>`)
        .join("")}</tbody></table></div>`) +
      `<div class="note">${ic("info")}<p class="t12">Devices are identified by the client certificate Cloudflare checks at every request (mTLS). Disk encryption and OS checks belong to Cloudflare device posture, not this list.</p></div>`;
  },
});

A.revokeDev = (t) =>
  confirmType({
    title: `Revoke “${t.dataset.n}”?`, body: "Its certificate is no longer accepted and any session on it ends now. The owner keeps their account and other devices.", phrase: t.dataset.n!, cta: C.btn.revokeDevice, icon: "ban",
    then: () => needPasskey(C.btn.revokeDevice, t.dataset.n!, async () => {
      await post(`/api/admin/devices/${t.dataset.x}/revoke`, { passkey: await vault.actionProof("device.revoke", { id: t.dataset.x! }) });
      toast(C.toast.deviceRevoked, "ban");
      reload("devices");
    }),
  });

A.enroll = () => openM({ t: "enroll", owner: "", name: "", plat: "Windows", fp: "", err: "", done: null });
M.enroll = (m) => {
  const people = ((S.data["users"] as Json)?.people as Json[]) ?? [];
  if (m.done)
    return `<div class="dlg" role="dialog" aria-modal="true" aria-labelledby="ent"><h2 id="ent" class="t20 b">Enroll a device</h2><div class="row gap10"><span class="av inv">${ic("check", "s16")}</span><span class="b">${esc(m.name)} is enrolled</span></div><dl class="kv t12 kv110"><dt>Owner</dt><dd>${esc(nameOf(m.owner as string))}</dd><dt>Certificate</dt><dd class="mono breakall">${esc((m.fp as string).toUpperCase().match(/.{2}/g)!.slice(0, 8).join(":"))}…</dd></dl><div class="row jc-end"><button class="btn bp" data-a="close" autofocus>${C.btn.done}</button></div></div>`;
  return `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="ent" data-f="enroll" novalidate><h2 id="ent" class="t20 b">Enroll a device</h2>
 <p class="t12 mu">Install a client certificate from your device CA on the device (the README has an openssl recipe), then register its SHA-256 fingerprint here.</p>
 <div><label class="lbl" for="eno">Owner</label><select id="eno" class="inp">${people.filter((p) => p.status !== "removed").map((p) => `<option value="${p.id}" ${m.owner === p.id ? "selected" : ""}>${esc(p.name || p.email)}</option>`).join("")}</select></div>
 <div><label class="lbl" for="enn">Device name</label><input id="enn" class="inp" value="${esc(m.name)}" placeholder="For example: Dispatch laptop" autofocus></div>
 <div><label class="lbl" for="enp">Platform</label><select id="enp" class="inp">${["Windows", "macOS", "iOS or iPadOS", "Android", "Linux"].map((x) => `<option ${m.plat === x ? "selected" : ""}>${x}</option>`).join("")}</select></div>
 <div><label class="lbl" for="enf">Certificate fingerprint (SHA-256)</label><input id="enf" class="inp mono" value="${esc(m.fp)}" placeholder="AB:CD:…">${fieldErr("enf", m.err as string)}</div>
 <div class="row jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bp">${ic("key")}${C.btn.enroll}</button></div></form>`;
};
F.enroll = (f) => {
  const m = modal!;
  m.owner = $<HTMLSelectElement>("#eno", f)!.value;
  m.name = $<HTMLInputElement>("#enn", f)!.value.trim();
  m.plat = $<HTMLSelectElement>("#enp", f)!.value;
  m.fp = $<HTMLInputElement>("#enf", f)!.value.trim();
  const clean = (m.fp as string).replace(/:/g, "").toLowerCase();
  m.err = (m.name as string).length < 2 ? "Give the device a name people will recognise." : /^[0-9a-f]{64}$/.test(clean) ? "" : "Paste the certificate's SHA-256 fingerprint (64 hex characters).";
  if (m.err) return renderModal();
  const keep = { ...m };
  closeM();
  needPasskey(C.btn.enroll, keep.name as string, async () => {
    await post("/api/admin/devices", { userId: keep.owner, name: keep.name, platform: keep.plat, fingerprint: keep.fp, passkey: await vault.actionProof("device.enroll", { userId: keep.owner as string, fingerprint: keep.fp as string }) });
    toast(C.toast.enrolled, "laptop");
    delete S.data["devices"];
    setTimeout(() => openM({ ...keep, t: "enroll", done: true, fp: clean }), 500);
    render();
  });
};

// ---------------- /admin/folders ----------------
let afSel = "";
route("/admin/folders", {
  area: "admin", name: "Folders overview", needs: "unlocked",
  view: () => {
    const { st, d } = load<Json>("afolders", "/api/admin/folders");
    const fs = (d?.folders as Json[]) ?? [];
    const sel = fs.find((f) => f.id === afSel) ?? fs[0];
    return pageHead("Folders", "Names and counts only. Contents are hidden by design.") + `<div class="row wrap gap24 ai-start"><div class="col grow gap12 afmain">${listState("afolders", st !== "populated" ? (st as ListState) : fs.length ? "populated" : "empty", () => `<div class="tbw"><table class="stack dense"><thead><tr><th>Folder</th><th>Owner</th><th>Members</th><th>Passwords</th><th>Created</th><th>Last activity</th></tr></thead><tbody>${fs
      .map((f) => `<tr class="${f.id === sel?.id ? "sel" : ""}"><td data-l="Folder"><button class="rowbtn row" data-a="afSel" data-x="${f.id}" aria-pressed="${f.id === sel?.id}">${ic("folder")}${esc(f.name)}</button></td><td data-l="Owner">${esc(nameOf(f.ownerId))}</td><td class="mono" data-l="Members">${f.members}</td><td class="mono" data-l="Passwords">${f.passwords}</td><td class="mu" data-l="Created">${esc(when(f.createdAt))}</td><td class="mu" data-l="Last activity">${esc(when(f.lastActivityAt))}</td></tr>`)
      .join("")}</tbody></table></div>`)}</div>
 ${sel ? `<aside class="card pad col gap16 afside" aria-label="Folder detail"><div class="col gap4"><span class="t12 mu">Selected folder</span><h2 class="t20 b">${esc(sel.name)}</h2></div><dl class="kv t12 kv100"><dt>Owner</dt><dd>${esc(nameOf(sel.ownerId))}</dd><dt>Members</dt><dd>${sel.members}</dd><dt>Passwords</dt><dd class="mono">${sel.passwords}</dd><dt>Key version</dt><dd class="mono">v${sel.keyVersion}${sel.rotationPending ? " · rotation pending" : ""}</dd></dl>
  <div class="hiddenbox"><span class="iconbox56">${ic("eyeoff", "s24")}</span><p class="b">Contents are hidden by design</p><p class="t12 mu">Titles, usernames, passwords and notes are encrypted with keys only folder members hold. There is no way to open a folder from management.</p></div></aside>` : ""}</div>`;
  },
});
A.afSel = (t) => {
  afSel = t.dataset.x!;
  render();
};

// ---------------- /admin/audit ----------------
const af = { actor: "", action: "", device: "", from: "", to: "" };
let audOpen = 0;

const auditUrl = () => `/api/admin/audit?actor=${encodeURIComponent(af.actor)}&action=${encodeURIComponent(af.action)}&device=${encodeURIComponent(af.device)}&from=${af.from}&to=${af.to}`;

route("/admin/audit", {
  area: "admin", name: "Audit log", needs: "unlocked",
  view: () => {
    const { st, d } = load<Json>("audit", auditUrl());
    const rows = (d?.events as Json[]) ?? [];
    const lv = d?.lastVerify;
    const verifying = S.data["verifying"] === true;
    const actors = new Map<string, string>(), devices = new Set<string>();
    for (const r of rows) {
      actors.set(r.actorId, r.actor);
      devices.add(r.device);
    }
    const ok = lv ? lv.result === "ok" : null;
    return pageHead("Audit log", "Append-only. Every event is hashed together with the one before it.", `<button class="btn bs" data-a="exportAudit">${ic("download")}${C.btn.export}</button>`) + `
 <div class="card row wrap auditbar gap16" role="status">${verifying ? bdg("Verifying the chain…", "ou", "clock") : ok === false ? `<span class="bdg re bigbdg">${ic("alert")}Hash chain broken</span>` : ok ? `<span class="bdg so bigbdg">${ic("check")}Hash chain verified</span>` : bdg("Not verified yet", "ou", "info")}<span class="col t12 grow"><span>${lv ? `<span class="b">Last verified ${esc(fmtTime(lv.at))}</span> · ${esc(lv.events)} events${ok ? " · no gaps, no edits" : ` · ${esc(lv.result)}`}` : "Run a check to compare every event with the one before it."}</span>${d ? `<span class="mu">Head <span class="mono c-text">${esc(hex(d.head).slice(0, 16))}…</span> · ${secureCopy(d.total)} events</span>` : ""}</span><button class="btn bs" data-a="verifyNow" ${verifying ? "disabled" : ""}>${ic("refresh")}${C.btn.verify}</button></div>
 <form class="row wrap gap12 ai-end" data-f="auditFilter" novalidate>
  <div><label class="lbl t12" for="afw">Person</label><select id="afw" class="inp w190"><option value="">Everyone and system</option>${[...actors].map(([id, l]) => `<option value="${esc(id)}" ${af.actor === id ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></div>
  <div><label class="lbl t12" for="afa">Action</label><select id="afa" class="inp w170"><option value="">All actions</option>${["auth", "vault", "entry", "folder", "invite", "user", "device", "passkey", "approval", "policy", "lockdown", "audit", "backup"].map((a) => `<option value="${a}." ${af.action === a + "." ? "selected" : ""}>${a}.*</option>`).join("")}</select></div>
  <div><label class="lbl t12" for="afd1">From</label><input id="afd1" type="date" class="inp mono w170" value="${af.from}"></div><div><label class="lbl t12" for="afd2">To</label><input id="afd2" type="date" class="inp mono w170" value="${af.to}"></div>
  <div><label class="lbl t12" for="afv">Device</label><select id="afv" class="inp w180"><option value="">All devices</option>${[...devices].map((x) => `<option ${af.device === x ? "selected" : ""}>${esc(x)}</option>`).join("")}</select></div><button class="btn bs">Apply</button></form>` +
      listState("audit", st !== "populated" ? (st as ListState) : rows.length ? "populated" : "empty", () => `<div class="tbw"><table class="dense"><thead><tr><th><span class="sr">Details</span></th><th>Seq</th><th>Time</th><th>Who</th><th>Action</th><th>Target</th><th>Hash</th></tr></thead><tbody>${rows
        .map((a) => {
          const o = audOpen === a.seq;
          const sec = /fail|lockout|role|lockdown|remove/.test(a.action);
          const h = hex(a.hash);
          return `<tr class="${o ? "sel" : ""}"><td class="w52"><button class="btn bg ib" data-a="audToggle" data-x="${a.seq}" aria-expanded="${o}" aria-label="Details for event ${a.seq}">${ic(o ? "chevd" : "chev", "s16")}</button></td><td class="mono t12 mu">${a.seq}</td><td class="mono t12 nowrap">${esc(fmtTime(a.at))}</td><td>${esc(a.actor)}</td><td>${bdg(a.action, sec ? "re" : "ou", sec ? "alert" : undefined)}</td><td class="t12">${esc(target(a))}</td><td class="mono t12">${h.slice(0, 8)}…${h.slice(-4)}</td></tr>${o ? `<tr><td colspan="7" class="auddetail"><dl class="kv t12"><dt>Device</dt><dd>${esc(a.device)}</dd><dt>Network</dt><dd>${esc(a.network)}</dd><dt>Details</dt><dd class="mono">${esc(JSON.stringify(a.detail))}</dd><dt>Event hash</dt><dd class="mono breakall">${h}</dd><dt>Previous hash</dt><dd class="mono breakall">${hex(a.prev)}</dd></dl></td></tr>` : ""}`;
        }).join("")}</tbody></table></div>`);
  },
});

function hex(b64s: string): string {
  if (!b64s) return "";
  return [...atob(b64s)].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
}
function target(a: Json): string {
  // Entry titles are never in the audit log (A2): show the entry ID and its folder.
  if (a.targetType === "entry") return `entry ${a.targetId.slice(0, 8)}${a.detail?.folder ? ` in folder ${a.detail.folder.slice(0, 8)}` : ""}`;
  if (a.targetType === "user") return nameOf(a.targetId) || a.targetId;
  return a.targetId ? `${a.targetType} ${a.targetId.slice(0, 8)}` : a.targetType;
}

F.auditFilter = (f) => {
  af.actor = $<HTMLSelectElement>("#afw", f)!.value;
  af.action = $<HTMLSelectElement>("#afa", f)!.value;
  af.device = $<HTMLSelectElement>("#afv", f)!.value;
  af.from = $<HTMLInputElement>("#afd1", f)!.value;
  af.to = $<HTMLInputElement>("#afd2", f)!.value;
  reload("audit");
};
A.audToggle = (t) => {
  const s = Number(t.dataset.x);
  audOpen = audOpen === s ? 0 : s;
  render();
};
A.verifyNow = async () => {
  S.data["verifying"] = true;
  render();
  try {
    const r = await post<Json>("/api/admin/audit/verify");
    toast(r.ok ? `Hash chain verified. ${secureCopy(r.events)} events, no gaps.` : `Hash chain broken: ${r.result}`, r.ok ? "check" : "alert", 6000);
  } finally {
    delete S.data["verifying"];
    reload("audit");
  }
};
A.exportAudit = async () => {
  const res = await fetch("/api/admin/audit/export", { credentials: "same-origin" });
  if (!res.ok) return errorToast(new ApiError(res.status, "export_failed"));
  const text = await res.text();
  openM({ t: "export", text, n: text.trim().split("\n").length - 1 });
};
M.export = (m) => `<div class="dlg w" role="dialog" aria-modal="true" aria-labelledby="ext"><h2 id="ext" class="t20 b">Export audit log</h2><p class="mu">Signed JSON Lines, one event per line, including both hashes, and a signed last line. Contains names, devices and networks. No secrets.</p><pre id="expre">${esc(m.text)}</pre><div class="row wrap jc-end gap12"><button class="btn bs" data-a="close">Close</button><button class="btn bp" data-a="copyExport" autofocus>${ic("copy")}Copy ${m.n} events</button></div></div>`;
A.copyExport = () => copyText(String(modal?.text ?? ""), "");

// ---------------- /admin/health ----------------
const fmtBytes = (n: number) => (n > 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GB` : n > 1 << 20 ? `${Math.round(n / (1 << 20))} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
const uptime = (s: number) => {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
  return d ? `${d} d ${h} h` : `${h} h ${Math.floor((s % 3600) / 60)} m`;
};

route("/admin/health", {
  area: "admin", name: "Backups and health", needs: "unlocked",
  view: () => {
    const { st, d } = load<Json>("health", "/api/admin/health");
    const head = pageHead("Backups and health", "", `<button class="btn bs" data-a="backupNow" ${S.data["backingUp"] ? "disabled" : ""}>${ic("db")}${S.data["backingUp"] ? "Backing up…" : C.btn.backupNow}</button><button class="btn bp" data-a="restoreTestInfo">${ic("refresh")}${C.btn.restoreTest}</button>`);
    if (st !== "populated") return head + listState("users", st as ListState, () => "");
    const backups = (d.backups as Json[]).filter((b) => b.kind !== "restore-test");
    const last = backups.find((b) => b.result === "ok");
    const rt = (d.backups as Json[]).find((b) => b.kind === "restore-test");
    const tun = d.tunnel;
    const svc: [string, string, string, string, string][] = [
      ["App", "Healthy", `Version ${esc(d.version)} · up ${uptime(Math.floor(Date.now() / 1000) - d.startedAt)}`, "so", "check"],
      ["Database", "Healthy", `SQLite (WAL) · ${fmtBytes(d.databaseBytes)}`, "so", "check"],
      ["Cloudflare Tunnel", tun.status === "healthy" ? "Healthy" : tun.status === "down" ? "Down" : tun.status === "degraded" ? "Degraded" : "Unknown", esc(tun.detail), tun.status === "healthy" ? "so" : "re", tun.status === "healthy" ? "check" : "alert"],
      ["Backup job", d.backupsConfigured ? "Configured" : "Not set up", d.backupsConfigured ? "steelpass-backup.timer runs it daily" : "Set backup_recipient and backup_dir, then enable the timer", d.backupsConfigured ? "so" : "re", d.backupsConfigured ? "check" : "alert"],
    ];
    return head + `
 <div class="g6">${tile("Last backup", last ? esc(new Date(last.at * 1000).toTimeString().slice(0, 5)) : "None", last ? `<span class="row">${ic("check", "s16")}${esc(when(last.at))}</span>` : '<span class="b">No backup yet</span>', !last)}${tile("Backup size", last ? fmtBytes(last.bytes) : "–", '<span class="mu">encrypted with age</span>')}${tile("Restore test", rt ? (rt.result === "ok" ? "Passed" : "Failed") : "Never", rt ? `<span class="mu">${esc(when(rt.at))} · ${esc(rt.note)}</span>` : '<span class="b">Not run yet</span>', !rt || rt.result !== "ok")}${tile("Version", esc(d.version), '<span class="mu">this server</span>')}${tile("Uptime", uptime(Math.floor(Date.now() / 1000) - d.startedAt), `<span class="mu">since ${esc(when(d.startedAt))}</span>`)}${tile("Database size", fmtBytes(d.databaseBytes), '<span class="mu">SQLite, WAL mode</span>')}</div>
 <div class="row wrap gap24 ai-start"><section class="card ovh svccard"><h2 class="t16 b cardhead2">Services</h2>${svc.map(([n, s, dd, k, i]) => `<div class="row gap12 svcrow"><span class="col grow"><span class="b">${n}</span><span class="t12 mu">${dd}</span></span>${bdg(s, k, i)}</div>`).join("")}</section>
 <section class="card ovh histcard"><div class="row sp cardhead2"><h2 class="t16 b">History</h2><span class="t12 mu">Kept 30 days, encrypted</span></div>${(d.backups as Json[]).length ? `<div class="ovx"><table class="stack dense"><thead><tr><th>Started</th><th>Type</th><th>Size</th><th>Result</th><th><span class="sr">Actions</span></th></tr></thead><tbody>${(d.backups as Json[]).map((b) => `<tr><td class="mono t12" data-l="Started">${esc(fmtTime(b.at))}</td><td data-l="Type">${esc({ scheduled: "Scheduled backup", manual: "Manual backup", "restore-test": "Restore test" }[b.kind as string] ?? b.kind)}</td><td class="mono" data-l="Size">${b.bytes ? fmtBytes(b.bytes) : "–"}</td><td data-l="Result">${b.result === "ok" ? bdg(b.kind === "restore-test" ? "Restored OK" : "Verified", "so", "check") : bdg(`Failed: ${b.note}`, "re", "alert")}</td><td class="ta-right" data-l="">${vault.me?.user.role === "owner" && b.result === "ok" && b.kind !== "restore-test" ? `<button class="btn bg sm" data-a="restoreReq" data-x="${esc(b.file)}">Restore…</button>` : ""}</td></tr>`).join("")}</tbody></table></div>` : '<p class="t12 mu pad16">No backups yet. Run one now, or enable steelpass-backup.timer on the server.</p>'}</section></div>`;
  },
});


A.backupNow = async () => {
  S.data["backingUp"] = true;
  render();
  try {
    const r = await post<Json>("/api/admin/backup");
    toast(`Backup done: ${r.file}`, "db");
  } catch (e) {
    errorToast(e instanceof ApiError && e.code === "backup_not_configured" ? new Error("Backups aren't set up: add backup_recipient and backup_dir to the config.") : e);
  } finally {
    delete S.data["backingUp"];
    reload("health");
  }
};

/** Restore tests need the age key file, which never lives on the server. */
A.restoreTestInfo = () =>
  openM({ t: "info", icon: "refresh", title: "Run a restore test", body: `The key that decrypts backups is kept offline, so the test runs on the server with that key file:<pre>steelpass restore-test -config /etc/steelpass/config.json -identity /media/usb/steelpass-backup.key</pre>The result appears in the history here.` });

A.restoreReq = (t) => openM({ t: "restoreReq", file: t.dataset.x, err: "" });
M.restoreReq = (m) => `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="rrt" data-f="restoreReq" novalidate><h2 id="rrt" class="t20 b">Restore this backup?</h2><p class="mu">Everything after <span class="mono">${esc(m.file)}</span> is rolled back for everyone. The current database is kept aside on the server.</p><div><label class="lbl" for="rrw">Reason, for the approver</label><textarea id="rrw" class="inp ${m.err ? "err" : ""}" rows="3" autofocus></textarea>${fieldErr("rrw", m.err as string)}</div><div class="note">${ic("info")}<p class="t12">Another Owner approves. They get a one-time token to run <span class="mono">steelpass restore</span> on the server with the service stopped.</p></div><div class="row wrap jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bp">${ic("key")}${C.btn.sendApproval}</button></div></form>`;
F.restoreReq = (f) => {
  const m = modal!;
  const why = $<HTMLTextAreaElement>("#rrw", f)!.value.trim();
  if (!why) {
    m.err = C.err.reason;
    return renderModal();
  }
  const file = m.file as string;
  closeM();
  needPasskey("Request: restore a backup", file, async () => {
    await post("/api/owner/restore", { file, reason: why, passkey: await vault.actionProof("request.restore", { file }) });
    toast(C.toast.requestSent, "check");
  });
};

/** An admin offered ownership sees it on the dashboard and accepts or declines. */
function transferOffer(): string {
  const t = load<Json>("transferOffer", "/api/transfer").d?.transfer;
  if (!t || t.to !== vault.me?.user.id) return "";
  return `<section class="card pad col gap12 strongcard"><h2 class="t16 b row">${ic("swap")}Ownership offered to you</h2><p class="mu">${esc(nameOf(t.from))} wants to hand you their Owner role. Another Owner already approved. If you accept, you join the Owners and they become an Admin.</p><p class="t12 mu">Expires ${esc(fmtTime(t.expiresAt))}.</p><div class="row wrap gap12"><button class="btn bp" data-a="trAccept" data-x="${t.id}">${ic("key")}Accept ownership</button><button class="btn bs" data-a="trDecline" data-x="${t.id}">Decline</button></div></section>`;
}

A.trAccept = () => {
  const t = (S.data["transferOffer"] as Json).transfer;
  const st = unb64(t.statement);
  // Check the record before signing: it must follow the verified head and swap exactly these two people.
  const problem = vault.checkProposal("transfer-ownership", st, t.from, { userId: vault.me!.user.id });
  if (problem) return openM({ t: "info", icon: "alert", title: "This transfer can't be accepted", body: esc(problem) });
  needPasskey("Accept ownership", `from ${nameOf(t.from)}`, async () => {
    await post(`/api/transfer/${t.id}/accept`, { signature: vault.signStatement(st), passkey: await vault.actionProof("transfer.accept", { id: t.id }) });
    await vault.refreshMe();
    await vault.load();
    toast("You are now an Owner.", "key");
    reload("transferOffer", "dash");
  });
};
A.trDecline = (t) =>
  needPasskey("Decline ownership", "", async () => {
    await post(`/api/transfer/${t.dataset.x}/cancel`, { passkey: await vault.actionProof("transfer.cancel", { id: t.dataset.x! }) });
    toast(C.toast.transferCancelled, "x");
    reload("transferOffer");
  });
