// Owner-only screens (routes /owner/*). The server enforces every rule here;
// four-eyes requests go to another owner (A8), each with its own passkey check.
import { ApiError, post, unb64 } from "../api";
import { A, F, I, load, pageHead, reload, render, route, S } from "../app";
import { C } from "../copy";
import { $, av, bdg, esc, fieldErr, fmtTime, ic, rb, when } from "../ui/dom";
import { closeM, confirmType, copyText, listState, M, modal, needPasskey, openM, renderModal, toast, type ListState } from "../ui/ui";
import { vault } from "../vault";
import { tile } from "./admin";

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

export const people = (): Json[] => ((load<Json>("users", "/api/admin/users").d?.people as Json[]) ?? []);
export const nameOf = (id: string): string => {
  const p = people().find((x) => x.id === id);
  return p ? p.name || p.email : vault.name(id);
};

// ---------------- policy labels ----------------
const POLICY: Record<string, [string, string]> = {
  passkeys_min: ["Passkeys per user", "Minimum number of passkeys each person must keep. Below this they can't remove one and are asked to add more."],
  session_absolute: ["Session lifetime", "Everyone signs in again with a passkey after this long, active or not."],
  session_idle: ["Idle lifetime", "The vault locks after this long without activity."],
  invite_expiry: ["Invite expiry", "How long a new invite link works. Admins can pick shorter, never longer."],
  clipboard_clear: ["Clipboard clear time", "Copied usernames and passwords are cleared from the clipboard after this."],
  require_device: ["Require enrolled device", "Sign-in works only on devices with a SteelPass certificate."],
};
const ORDER = ["passkeys_min", "session_absolute", "session_idle", "invite_expiry", "clipboard_clear", "require_device"];
export function policyValue(v: string): string {
  const m = /^(\d+)([hms])$/.exec(v);
  if (!m) return v === "on" ? "On" : v === "off" ? "Off" : v;
  const n = Number(m[1]);
  if (m[2] === "h") return n === 168 ? "7 days" : `${n} hours`;
  return `${n} ${m[2] === "m" ? "minutes" : "seconds"}`;
}

// ---------------- approvals: wording ----------------
const KIND: Record<string, string> = { "recovery-setup": "Recovery setup", "appoint-admin": "Appoint admin", "remove-admin": "Remove admin", "revoke-all-devices": "Revoke all devices", "change-policy": "Change org policy", "transfer-ownership": "Transfer ownership", "restore-backup": "Restore a backup", decommission: "Decommission" };
function what(a: Json): string {
  const p = a.params ?? {};
  switch (a.kind) {
    case "appoint-admin": return `Appoint ${nameOf(p.userId)} as Admin`;
    case "remove-admin": return `Remove admin ${nameOf(p.userId)}`;
    case "revoke-all-devices": return `Revoke all devices of ${nameOf(p.userId)}`;
    case "change-policy": return `${POLICY[p.key]?.[0] ?? p.key} → ${policyValue(p.value)}`;
    case "restore-backup": return `Restore backup ${p.file}`;
    case "transfer-ownership": return `Transfer ownership from ${nameOf(a.requestedBy)} to ${nameOf(p.userId)}`;
    case "recovery-setup": return "Set up split recovery (2 of 3)";
    case "decommission": return "Decommission the organization";
  }
  return KIND[a.kind] ?? a.kind;
}
function impact(a: Json): string {
  switch (a.kind) {
    case "appoint-admin": return "Gets access to people, devices, audit and health. Can't see passwords.";
    case "remove-admin": return "Stays a Member and keeps their vault. Loses access to management. No keys rotate.";
    case "revoke-all-devices": return "Their devices stop working and their sessions end. They can't sign in until re-enrolled. Folders are unaffected.";
    case "change-policy": return "Applies to everyone from their next sign-in or unlock.";
    case "restore-backup": return "Rolls the vault back to that backup for everyone. The approver gets a one-time token to run the restore on the server.";
    case "transfer-ownership": return `${nameOf(a.params?.userId)} must then accept within 48 hours. ${nameOf(a.requestedBy)} becomes an Admin. Nobody's passwords change.`;
    case "recovery-setup": return "Signs a new recovery key into the organization record. Custodians each pick up one share. The key can only add an Owner; it can't open any vault.";
    case "decommission": return "After 7 days nobody can sign in, and the server operator can destroy all data. Any Owner can cancel during the hold.";
  }
  return "";
}
export const expired = (a: Json) => a.status === "expired" || (a.status === "pending" && a.expiresAt <= Date.now() / 1000);
const left = (a: Json) => {
  const s = a.expiresAt - Date.now() / 1000;
  return s <= 0 ? `Expired ${fmtTime(a.expiresAt)}` : `Expires in ${s > 3600 ? Math.floor(s / 3600) + " h" : Math.max(1, Math.floor(s / 60)) + " min"}`;
};

// ---------------- /owner/admins ----------------
const MATRIX: [string, number | "a", number | "a", number | "a"][] = [
  ["Sign in and use own vault", 1, 1, 1], ["Share own folders", 1, 1, 1], ["View dashboard, alerts and health", 1, 1, 0],
  ["Invite, suspend and remove members", 1, 1, 0], ["Enroll and revoke devices", 1, 1, 0], ["Read and export the audit log", 1, 1, 0],
  ["Revoke all devices of a person", "a", "a", 0], ["Appoint and remove admins", "a", 0, 0], ["Change organization policy", "a", 0, 0],
  ["Recovery setup, drills and use", "a", 0, 0], ["Restore a backup", "a", 0, 0], ["Transfer ownership", "a", 0, 0],
  ["Start or lift emergency lockdown", 1, 0, 0], ["See anyone's stored passwords", 0, 0, 0],
];
const cell = (v: number | "a") =>
  v === 1 ? `<td class="ta-center">${ic("check")}<span class="sr">Allowed</span></td>`
    : v === "a" ? `<td class="ta-center"><span class="row t12 jc-center">${ic("check", "s16")}With approval</span></td>`
      : `<td class="ta-center dim">${ic("dash")}<span class="sr">Not allowed</span></td>`;

route("/owner/admins", {
  area: "owner", name: "Admins and roles", needs: "unlocked",
  view: () => {
    const all = people();
    const { st } = load<Json>("users", "/api/admin/users");
    const roles = load<Json>("roleEvents", "/api/admin/audit?action=user.role").d;
    const pend = ((load<Json>("approvalsPending", "/api/owner/approvals?status=pending").d?.requests as Json[]) ?? []).filter((a) => !expired(a));
    const lastRole = new Map<string, Json>();
    for (const e of ((roles?.events as Json[]) ?? []).slice().reverse()) lastRole.set(e.targetId, e);
    const admins = all.filter((p) => p.role === "admin" || p.role === "owner");
    const cand = all.filter((p) => p.role === "member" && p.status === "active");
    return pageHead("Admins and roles", "Appointing or removing an admin needs your passkey and another Owner's approval.") + `
 <div class="row wrap gap24 ai-start">
  <section class="card ovh adminscard">${listState("admins", st !== "populated" ? (st as ListState) : admins.length ? "populated" : "empty", () => `<div class="ovx"><table class="stack dense"><thead><tr><th>Name</th><th>Role</th><th>Appointed</th><th><span class="sr">Actions</span></th></tr></thead><tbody>${admins
    .map((p) => {
      const ev = lastRole.get(p.id);
      const req = pend.some((a) => a.params?.userId === p.id);
      return `<tr><td data-l="Name"><span class="row gap10">${av(p.name || p.email)}<a class="rowbtn" href="/admin/users/${p.id}">${esc(p.name || p.email)}</a></span></td><td data-l="Role">${rb(p.role)}</td><td class="t12" data-l="Appointed">${p.role === "owner" ? "Founding owner" : ev ? `${esc(when(ev.at))} · approved by ${esc(ev.actor)}` : esc(when(p.createdAt))}</td><td class="ta-right" data-l="">${p.role === "admin" ? (req ? bdg("Removal requested", "ou", "clock") : `<button class="btn bd sm" data-a="rmAdmin" data-x="${p.id}">${ic("trash", "s16")}${C.btn.removeAdmin}</button>`) : ""}</td></tr>`;
    }).join("")}</tbody></table></div>`)}</section>
  <form class="card pad col gap14 appointcard" data-f="appoint" novalidate><h2 class="t16 b">Appoint an admin</h2>
   <div><label class="lbl" for="apm">Member</label><select id="apm" class="inp ${S.screen.apErr ? "err" : ""}"><option value="">Choose a member</option>${cand.filter((p) => !pend.some((a) => a.params?.userId === p.id)).map((p) => `<option value="${p.id}">${esc(p.name || p.email)}</option>`).join("")}</select>${fieldErr("apm", S.screen.apErr)}</div>
   <div><label class="lbl" for="apr">Reason, for the approver</label><textarea id="apr" class="inp" rows="2"></textarea></div>
   <div class="note">${ic("info")}<p class="t12">Admins manage people and devices. They can't see passwords, appoint admins or change policy.</p></div>
   <button class="btn bp">${ic("key")}${C.btn.appoint}</button></form></div>
 <section class="card ovh"><div class="row sp wrap cardhead2 gap12"><h2 class="t16 b">Role permissions</h2><span class="row t12 mu gap14"><span class="row">${ic("check", "s16")}Allowed</span><span class="row">${ic("dash", "s16")}Not allowed</span></span></div>
  <div class="ovx"><table class="dense"><thead><tr><th>Action</th><th class="ta-center">Owner</th><th class="ta-center">Admin</th><th class="ta-center">Member</th></tr></thead><tbody>${MATRIX.map((r) => `<tr${r[0].startsWith("See anyone") ? ' class="ruleline"' : ""}><td class="b">${r[0]}</td>${cell(r[1])}${cell(r[2])}${cell(r[3])}</tr>`).join("")}</tbody></table></div>
  <p class="t12 rulenote"><span class="b">The last row is the rule.</span> <span class="mu">No role can ever see stored passwords. They are encrypted to each member's own keys.</span></p></section>`;
  },
});

function sendRequest(title: string, detail: string, run: () => Promise<void>): void {
  needPasskey(title, detail, async () => {
    await run();
    toast(C.toast.requestSent, "check");
    reload("approvalsPending", "approvals", "users", "policy");
  });
}

F.appoint = (f) => {
  const id = $<HTMLSelectElement>("#apm", f)!.value;
  const why = $<HTMLTextAreaElement>("#apr", f)!.value.trim();
  S.screen.apErr = !id ? "Choose the member to appoint." : !why ? C.err.reason : "";
  if (S.screen.apErr) return render();
  sendRequest(`Appoint ${nameOf(id)} as Admin`, "Another Owner approves next", async () => {
    await post("/api/owner/admins/appoint", { userId: id, reason: why, passkey: await vault.actionProof("request.appoint", { userId: id }) });
  });
};
A.rmAdmin = (t) => {
  const id = t.dataset.x!, n = nameOf(id);
  confirmType({
    title: `Remove ${n} as Admin?`, body: `${esc(n)} becomes a Member and keeps their vault. The request goes to another Owner for approval.`, phrase: n, cta: C.btn.removeAdmin, icon: "trash",
    then: () => sendRequest(C.btn.removeAdmin, n, async () => {
      await post("/api/owner/admins/remove", { userId: id, reason: "Remove admin role", passkey: await vault.actionProof("request.remove_admin", { userId: id }) });
    }),
  });
};

// ---------------- /owner/approvals ----------------
let apf = "open";
route("/owner/approvals", {
  area: "owner", name: "Approvals", needs: "unlocked",
  view: () => {
    people();
    const { st, d } = load<Json>("approvals", "/api/owner/approvals");
    const me = vault.me!.user.id;
    const all = (d?.requests as Json[]) ?? [];
    const rows = all.filter((a) => apf === "all" || (apf === "open" ? a.status === "pending" && !expired(a) : apf === "done" ? a.status === "approved" || a.status === "rejected" : expired(a)));
    return pageHead("Approvals", "Second-owner control. Sensitive actions wait here for another Owner and expire after 24 hours.", `<div class="seg" role="group" aria-label="Filter requests">${[["open", "Open"], ["done", "Decided"], ["expired", "Expired"], ["all", "All"]].map(([v, l]) => `<button class="btn" data-a="apf" data-x="${v}" aria-pressed="${apf === v}">${l}</button>`).join("")}</div>`) +
      (st !== "populated" ? listState("approvals", st as ListState, () => "")
        : rows.length ? `<div class="col gap14">${rows.map((a) => {
          const mine = a.requestedBy === me, ex = expired(a), pend = a.status === "pending" && !ex;
          const badge = ex ? bdg("Expired", "da", "x") : a.status === "approved" ? bdg("Approved", "so", "check") : a.status === "rejected" ? bdg("Rejected", "re", "x") : mine ? bdg("Waiting for another Owner", "ou", "clock") : bdg("Waiting for you", "ou", "clock");
          return `<article class="card col apcard${pend && !mine ? " strong" : ""}" aria-labelledby="ap-${a.id}">
  <div class="row wrap gap10"><span class="mono t12 mu">${a.id.slice(0, 8)}</span>${bdg(KIND[a.kind] ?? a.kind)}${badge}<span class="grow"></span><span class="t12 mu row">${ic("clock", "s16")}${esc(pend ? left(a) : ex ? left(a) : when(a.decidedAt))}</span></div>
  <h2 id="ap-${a.id}" class="t16 b">${esc(what(a))}</h2>
  <dl class="kv t12 kv100"><dt>Asked by</dt><dd>${esc(nameOf(a.requestedBy))}${mine ? " (you)" : ""} · ${esc(when(a.requestedAt))}</dd><dt>Reason</dt><dd>${esc(a.status === "rejected" ? "" : a.reason)}</dd><dt>Impact</dt><dd>${esc(impact(a))}</dd>${a.decidedBy ? `<dt>Decision</dt><dd>${a.status === "approved" ? "Approved" : "Rejected"} by ${esc(nameOf(a.decidedBy))}${a.status === "rejected" ? `: ${esc(a.reason)}` : ""}</dd>` : ""}</dl>
  <div class="row wrap jc-end gap12">${pend && !mine ? `<button class="btn bd" data-a="apReject" data-x="${a.id}">${ic("x")}${C.btn.reject}</button><button class="btn bp" data-a="apApprove" data-x="${a.id}">${ic("key")}${C.btn.approve}</button>` : pend ? `<span class="t12 mu">You can't approve your own request.</span>` : ex ? `<span class="t12 mu">Nothing happened. Ask again if it's still needed.</span>` : ""}</div></article>`;
        }).join("")}</div>`
          : `<div class="card emptycard">${ic("check", "s32")}<h2 class="t20 b">${C.empty.approvals[0]}</h2><p class="mu">${C.empty.approvals[1]}</p></div>`);
  },
});
A.apf = (t) => {
  apf = t.dataset.x!;
  render();
};
const findReq = (id: string): Json => ((S.data["approvals"] as Json)?.requests as Json[]).find((a) => a.id === id);
A.apApprove = (t) => {
  const a = findReq(t.dataset.x!);
  // Requests that change the organization record carry a proposal. This device
  // checks it says exactly what the request says before signing it.
  let rootSignature: Uint8Array | undefined;
  if (a.newRoot) {
    const st = unb64(a.newRoot);
    const problem = vault.checkProposal(a.kind, st, a.requestedBy, a.params ?? {});
    if (problem) return openM({ t: "info", icon: "alert", title: "This request can't be approved", body: esc(problem) + " Reject it and ask for a new one." });
    rootSignature = vault.signStatement(st);
  }
  needPasskey(`Approve: ${what(a)}`, `asked by ${nameOf(a.requestedBy)}`, async () => {
    const r = await post<Json>(`/api/owner/approvals/${a.id}/approve`, { passkey: await vault.actionProof("approval.approve", { id: a.id }), ...(rootSignature ? { rootSignature } : {}) });
    toast(C.toast.approved, "check");
    reload("approvals", "users", "approvalsPending");
    if (r?.restoreToken) setTimeout(() => openM({ t: "restoreToken", token: r.restoreToken, file: r.file }), 500);
  });
};
// Shown once, only to the approving Owner (decision B6).
M.restoreToken = (m) => `<div class="dlg w" role="dialog" aria-modal="true" aria-labelledby="rtk"><h2 id="rtk" class="t20 b">Restore approved</h2><p class="mu">This token works once, for 24 hours, and is shown only now. On the server, stop the service, then run:</p><pre>systemctl stop steelpass
sudo -u steelpass steelpass restore -config /etc/steelpass/config.json \\
  -backup ${esc(m.file)} \\
  -identity /media/usb/steelpass-backup.key \\
  -token ${esc(m.token)}
systemctl start steelpass</pre><div class="row wrap jc-end gap12"><button class="btn bs" data-a="copyToken">${ic("copy")}Copy token</button><button class="btn bp" data-a="close" autofocus>${C.btn.done}</button></div></div>`;
A.copyToken = () => copyText(String(modal?.token ?? ""), "");

A.apReject = (t) => openM({ t: "reject", id: t.dataset.x, err: "" });
M.reject = (m) => {
  const a = findReq(m.id as string);
  return `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="rjt" data-f="reject" novalidate><h2 id="rjt" class="t20 b">Reject this request?</h2><p class="mu">Nothing changes. ${esc(nameOf(a.requestedBy))} sees your reason.</p><div><label class="lbl" for="rjw">Reason</label><textarea id="rjw" class="inp ${m.err ? "err" : ""}" rows="3" autofocus></textarea>${fieldErr("rjw", m.err as string)}</div><div class="row jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bd">${ic("x")}${C.btn.reject}</button></div></form>`;
};
F.reject = async (f) => {
  const m = modal!;
  const why = $<HTMLTextAreaElement>("#rjw", f)!.value.trim();
  if (!why) {
    m.err = C.err.reason;
    return renderModal();
  }
  await post(`/api/owner/approvals/${m.id}/reject`, { reason: why });
  closeM();
  toast(C.toast.rejected, "x");
  reload("approvals");
};

// ---------------- /owner/policy ----------------
route("/owner/policy", {
  area: "owner", name: "Organization policy", needs: "unlocked",
  view: () => {
    people();
    const { st, d } = load<Json>("policy", "/api/owner/policy");
    const s = d?.settings ?? {};
    return pageHead("Organization policy", "Applies to everyone. Each change goes to another Owner for approval before it takes effect.") +
      (st !== "populated" ? listState("users", st as ListState, () => "") : `<section class="card ovh">${ORDER.map((k, i) => {
        const p = s[k];
        return `<div class="row wrap polrow${i < ORDER.length - 1 ? " bline" : ""}"><div class="col gap4 polname"><span class="b">${POLICY[k]![0]}</span><span class="t12 mu">${POLICY[k]![1]}</span>${p.pendingRequestId ? `<span class="t12 b row">${ic("clock", "s16")}Change requested, waiting for another Owner</span>` : ""}</div><span class="mono b polval">${esc(policyValue(p.value))}</span><span class="polbtn">${p.pendingRequestId ? bdg("Waiting for approval", "ou", "clock") : `<button class="btn bs" data-a="polReq" data-x="${k}">${C.btn.requestChange}</button>`}</span></div>`;
      }).join("")}</section>`);
  },
});
A.polReq = (t) => {
  const k = t.dataset.x!;
  const p = (S.data["policy"] as Json).settings[k];
  openM({ t: "pol", k, cur: p.value, opts: (p.allowed as string[]).filter((o) => o !== p.value), err: "" });
};
M.pol = (m) => `<form class="dlg" role="dialog" aria-modal="true" aria-labelledby="plt" data-f="pol" novalidate><h2 id="plt" class="t20 b">Change ${esc(POLICY[m.k as string]![0].toLowerCase())}</h2><dl class="kv t12 kv90"><dt>Now</dt><dd class="mono">${esc(policyValue(m.cur as string))}</dd></dl><div><label class="lbl" for="plv">New value</label><select id="plv" class="inp">${(m.opts as string[]).map((o) => `<option value="${o}">${esc(policyValue(o))}</option>`).join("")}</select></div><div><label class="lbl" for="plw">Reason</label><textarea id="plw" class="inp ${m.err ? "err" : ""}" rows="3" placeholder="For example: Finance asked for a shorter window after a shared-screen incident."></textarea>${fieldErr("plw", m.err as string)}</div><div class="note">${ic("info")}<p class="t12">Another Owner must approve within 24 hours. Until then the current value stays.</p></div><div class="row wrap jc-end gap12"><button type="button" class="btn bs" data-a="close">${C.btn.cancel}</button><button class="btn bp">${ic("key")}${C.btn.sendApproval}</button></div></form>`;
F.pol = (f) => {
  const m = modal!;
  const v = $<HTMLSelectElement>("#plv", f)!.value, why = $<HTMLTextAreaElement>("#plw", f)!.value.trim();
  if (!why) {
    m.err = C.err.reason;
    return renderModal();
  }
  const k = m.k as string;
  closeM();
  sendRequest(`Request: ${POLICY[k]![0]} ${policyValue(m.cur as string)} → ${policyValue(v)}`, "Sent to another Owner", async () => {
    await post("/api/owner/policy", { key: k, value: v, reason: why, passkey: await vault.actionProof("request.policy", { key: k, value: v }) });
  });
};

// ---------------- /owner/lockdown ----------------
const REASONS = ["Suspected stolen device with an active session", "Suspected admin account takeover", "Unexpected mass export of passwords"];
let lockTimer = 0;
const since = (t: number) => {
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  return `${String(Math.floor(s / 3600)).padStart(2, "0")}:${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
};

route("/owner/lockdown", {
  area: "owner", name: "Emergency lockdown", needs: "unlocked",
  view: () => {
    const { st, d } = load<Json>("lockdown", "/api/owner/lockdown");
    if (st !== "populated") return pageHead("Emergency lockdown") + listState("users", st as ListState, () => "");
    const ld = d.state;
    if (ld.active)
      return pageHead("Lockdown is on", "Sign-ins are blocked for everyone except Owners.") + `<div class="g4">${tile("Locked for", `<span id="lkfor">${since(ld.startedAt)}</span>`, `<span class="mu">since ${esc(fmtTime(ld.startedAt))}</span>`)}${tile("Blocked sign-in attempts", String(ld.blockedAttempts), '<span class="b">Refresh to update</span>', true)}${tile("Active sessions", String(d.sessions), '<span class="mu">besides yours</span>')}${tile("Reason", `<span class="t16">${esc(ld.reason)}</span>`, "")}</div>
  <section class="card pad col gap16 mw640 strongcard"><h2 class="t20 b">Lift lockdown</h2><ul class="list">${["Revoked the device that caused it", "Checked the audit log since the lockdown started"].map((x, i) => `<li><label class="row h44 gap10"><input type="checkbox" class="chk" data-c="liftChk" id="lc${i}">${x}</label></li>`).join("")}</ul>
   <div><label class="lbl" for="lfp">Type <span class="mono">LIFT LOCKDOWN</span></label><input id="lfp" class="inp mono" data-i="lfp" autocomplete="off"></div><p class="t12 mu">People sign in again with their passkeys. Revoked devices stay revoked.</p><button class="btn bp as-start" id="lfgo" data-a="liftGo" disabled>${ic("key")}${C.btn.lift}</button></section>`;
    return pageHead("Emergency lockdown", "Use it when you suspect a compromise in progress. It is deliberately hard to start.") + `
 <div class="g4">${tile("Sessions that end", String(d.sessions), `<span class="mu">on ${d.devices} devices</span>`)}${tile("People blocked", String(d.people), `<span class="mu">everyone except ${d.owners} Owners</span>`)}${tile("Invites paused", String(d.invites), '<span class="mu">links stop working</span>')}${tile("Keeps running", "Backups", '<span class="mu">and the audit log</span>')}</div>
 <div class="row wrap gap24 ai-start"><section class="card pad col gap12 ldwhat"><h2 class="t16 b">What lockdown does</h2><ul class="list">${[["logout", "Revokes every session at once, except yours"], ["ban", "Blocks all sign-ins except Owners until an Owner lifts it"], ["mail", "Revokes open invite links"], ["bell", "Shows a lockdown banner to Owners and Admins"], ["eyeoff", "Doesn't open, export or delete any password"]].map(([i, x]) => `<li>${ic(i!, "s16")}<span>${x}</span></li>`).join("")}</ul></section>
 <form class="dz pad col gap16 ldform" data-f="lock" novalidate><div class="row gap12">${ic("stop", "red s24")}<h2 class="t20 b">Start lockdown</h2></div>
  <div><label class="lbl" for="lkr">Reason, recorded in the audit log</label><select id="lkr" class="inp">${REASONS.map((r) => `<option>${r}</option>`).join("")}</select></div>
  <div><label class="lbl" for="lkp">Type <span class="mono">LOCK STEELPASS</span> to confirm</label><input id="lkp" class="inp mono" data-i="lkp" autocomplete="off"><p class="help e" id="lkpe" hidden>${ic("x", "s16")}${C.err.phrase}</p></div>
  <button class="btn bd as-start" id="lkgo" disabled>${ic("stop")}${C.btn.lock}</button><p class="t12 mu row">${ic("key", "s16")}Your passkey is asked next. Lockdown starts immediately after.</p></form></div>`;
  },
  after: () => {
    clearInterval(lockTimer);
    const ld = (S.data["lockdown"] as Json)?.state;
    if (ld?.active) lockTimer = window.setInterval(() => {
      const el = $("#lkfor");
      if (!el) return clearInterval(lockTimer);
      el.textContent = since(ld.startedAt);
    }, 1000);
  },
});

I.lkp = (t) => {
  const ok = t.value === "LOCK STEELPASS", bad = !!t.value && !"LOCK STEELPASS".startsWith(t.value);
  $<HTMLButtonElement>("#lkgo")!.disabled = !ok;
  $("#lkpe")!.hidden = !bad;
  t.classList.toggle("err", bad);
  t.classList.toggle("ok", ok);
};
F.lock = (f) => {
  if ($<HTMLInputElement>("#lkp", f)!.value !== "LOCK STEELPASS") return;
  const why = $<HTMLSelectElement>("#lkr", f)!.value;
  const d = S.data["lockdown"] as Json;
  needPasskey("Start emergency lockdown", `${d.sessions} sessions end · sign-ins blocked`, async () => {
    await post("/api/owner/lockdown/start", { reason: why, passkey: await vault.actionProof("lockdown.start", { reason: why }) });
    toast(C.toast.locked, "stop");
    await vault.refreshMe();
    reload("lockdown");
  });
};
const liftCheck = () => {
  const ok = $<HTMLInputElement>("#lfp")?.value === "LIFT LOCKDOWN" && $<HTMLInputElement>("#lc0")!.checked && $<HTMLInputElement>("#lc1")!.checked;
  $<HTMLButtonElement>("#lfgo")!.disabled = !ok;
};
I.lfp = liftCheck;
I.liftChk = liftCheck;
A.liftGo = () =>
  needPasskey("Lift emergency lockdown", "People can sign in again", async () => {
    await post("/api/owner/lockdown/lift", { passkey: await vault.actionProof("lockdown.lift", {}) });
    toast(C.toast.lifted, "unlock");
    await vault.refreshMe();
    reload("lockdown");
  });

// ---------------- /owner/transfer ----------------
const tr = { step: 0, to: "" };
route("/owner/transfer", {
  area: "owner", name: "Transfer ownership", needs: "unlocked",
  view: () => {
    const all = people();
    const admins = all.filter((p) => p.role === "admin" && p.status === "active" && vault.person(p.id)?.verified);
    const cur = load<Json>("transfer", "/api/transfer").d?.transfer;
    const pend = ((load<Json>("approvalsPending", "/api/owner/approvals?status=pending").d?.requests as Json[]) ?? []).find((a) => a.kind === "transfer-ownership" && !expired(a));
    const me = vault.me!.user.id;
    if (cur) return pageHead("Transfer ownership", "") + `<section class="card pad col gap16 mw640 strongcard"><div class="row gap12">${ic("clock", "s24")}<h2 class="t20 b">Waiting for ${esc(nameOf(cur.to))} to accept</h2></div><p class="mu">${esc(nameOf(cur.to))} must accept with their own passkey. Until then ${esc(nameOf(cur.from))} stays an Owner and nothing changes.</p><dl class="kv"><dt>Sent</dt><dd>${esc(when(cur.sentAt))}</dd><dt>Expires</dt><dd class="mono">${esc(fmtTime(cur.expiresAt))}</dd><dt>After they accept</dt><dd>${esc(nameOf(cur.from))} becomes an Admin</dd></dl><button class="btn bd as-start" data-a="trCancel" data-x="${cur.id}">${ic("x")}${C.btn.cancelTransfer}</button></section>`;
    if (pend) return pageHead("Transfer ownership", "") + `<section class="card pad col gap16 mw640 strongcard"><div class="row gap12">${ic("clock", "s24")}<h2 class="t20 b">Waiting for another Owner to approve</h2></div><p class="mu">${esc(what(pend))}. Once approved, the new owner gets 48 hours to accept.</p>${pend.requestedBy === me ? "" : `<a class="btn bp as-start" href="/owner/approvals">Review in Approvals</a>`}</section>`;
    const to = all.find((p) => p.id === tr.to);
    const phrase = to ? `transfer ownership to ${to.name || to.email}` : "";
    const L = ["Choose new owner", "Consequences", "Confirm"];
    return pageHead("Transfer ownership", "Hand your Owner role to an Admin. Another Owner approves, they accept, and you become an Admin.") + `<section class="card pad col gap18 mw720"><div class="col gap6"><div class="step" aria-hidden="true">${L.map((_, i) => `<i class="${i < tr.step ? "d" : i === tr.step ? "c" : ""}"></i>`).join("")}</div><p class="t12"><span class="b">Step ${tr.step + 1} of 3: ${L[tr.step]}</span></p></div>
 ${tr.step === 0 ? `<fieldset class="fs col gap8"><legend class="lbl">New owner (only Admins whose keys are verified can receive ownership)</legend>${admins.map((p) => `<label class="row gap12 radiorow${tr.to === p.id ? " on" : ""}"><input type="radio" name="tro" value="${p.id}" ${tr.to === p.id ? "checked" : ""} data-c="tro">${av(p.name || p.email)}<span class="col"><span class="b">${esc(p.name || p.email)}</span><span class="t12 mu">${esc(p.email)}</span></span></label>`).join("") || '<p class="t12 mu">No Admins yet. Appoint one first in Admins and roles.</p>'}</fieldset>`
   : tr.step === 1 ? `<ul class="list">${[["swap", `${esc(to?.name || "")} becomes an Owner alongside the other Owners.`], ["chevd", "You become an Admin and lose approvals, policy, recovery and lockdown."], ["split", "The recovery key stays as it is."], ["lock", `Your vault and folders don't change. ${esc(to?.name || "")} still can't see anyone's passwords.`]].map(([i, x]) => `<li>${ic(i!)}<span>${x}</span></li>`).join("")}</ul>`
   : `<div><label class="lbl" for="trp">Type <span class="mono">${esc(phrase)}</span></label><input id="trp" class="inp mono" data-i="trp" autocomplete="off"><p class="help e" id="trpe" hidden>${ic("x", "s16")}${C.err.phrase}</p></div><p class="t12 mu row">${ic("key", "s16")}Your passkey is asked next.</p>`}
 <div class="row gap12">${tr.step > 0 ? `<button class="btn bs" data-a="trStep" data-x="-1">${C.btn.back}</button>` : ""}${tr.step < 2 ? `<button class="btn bp grow" data-a="trStep" data-x="1" ${tr.to ? "" : "disabled"}>${tr.step === 1 ? "I understand" : C.btn.next}</button>` : `<button class="btn bd grow" id="trgo" data-a="trGo" disabled>${ic("swap")}${C.btn.transfer}</button>`}</div></section>`;
  },
});
I.tro = (t) => {
  tr.to = t.value;
  render();
};
A.trStep = (t) => {
  tr.step = Math.max(0, Math.min(2, tr.step + Number(t.dataset.x)));
  render();
};
I.trp = (t) => {
  const p = people().find((x) => x.id === tr.to);
  const ph = `transfer ownership to ${p?.name || p?.email}`;
  $<HTMLButtonElement>("#trgo")!.disabled = t.value !== ph;
  $("#trpe")!.hidden = !t.value || ph.startsWith(t.value);
};
A.trGo = () => {
  const target = vault.person(tr.to)!;
  const me = vault.me!.user.id;
  const owners = [...vault.chain!.head.owners.filter((o) => o.userId !== me), { userId: target.id, signPk: target.signPk }];
  needPasskey(`Transfer ownership to ${nameOf(target.id)}`, "Another Owner approves, then they accept within 48 hours", async () => {
    const { statement, signature } = vault.proposeRoot(owners, vault.chain!.head.recoveryPk);
    await post("/api/owner/transfer", { userId: target.id, statement, signature, reason: "Ownership transfer", passkey: await vault.actionProof("request.transfer", { userId: target.id }) });
    toast(C.toast.requestSent, "swap");
    tr.step = 0;
    tr.to = "";
    reload("transfer", "approvalsPending");
  });
};
A.trCancel = (t) =>
  needPasskey(C.btn.cancelTransfer, "", async () => {
    await post(`/api/transfer/${t.dataset.x}/cancel`, { passkey: await vault.actionProof("transfer.cancel", { id: t.dataset.x! }) });
    toast(C.toast.transferCancelled, "x");
    reload("transfer");
  });

// ---------------- /owner/danger ----------------
route("/owner/danger", {
  area: "owner", name: "Danger zone", needs: "unlocked",
  view: () =>
    pageHead("Danger zone", "Each action asks you to type a phrase, then your passkey.") + [
      ["archive", "Export audit archive", "A signed archive of every audit event with the hash chain, for auditors or legal hold.", "Contains names, devices and networks. No passwords.", "dzExport", C.btn.exportArchive, true],
      ["refresh", "Rotate directory signing key", "Would replace an Owner's own signing key, which cascades into every key they signed. Not part of v1.", "Not available in v1. Ownership transfer covers handing a seat to new keys.", "dzRotate", "Rotate directory signing key", false],
      ...(vault.me?.decommissionAt
        ? [["trash", "Decommission scheduled", `Shuts down on ${new Date(vault.me.decommissionAt * 1000).toDateString()}. Until then any Owner can cancel.`, "After the hold nobody can sign in, and the operator can run steelpass destroy.", "dzDecomCancel", "Cancel decommission", true]]
        : [["trash", "Decommission organization", "Shuts down this SteelPass permanently after a 7-day hold. Another Owner must approve first.", "Can't be undone after the hold: every vault, folder, device and backup is destroyed. Tell people to copy what they need.", "dzDecom", C.btn.decommission, true]]),
    ].map(([i, t, d, imp, a, b, live]) => `<section class="dz row wrap dzrow">${ic(i as string, "s24 red")}<div class="col gap4 dztext"><h2 class="t16 b">${t}</h2><p class="t12 mu">${d}</p><p class="t12"><span class="b">Impact:</span> ${imp}</p></div><button class="btn bd" data-a="${a}" ${live ? "" : "disabled"}>${ic(i as string)}${b}</button></section>`).join(""),
});
A.dzDecom = () => {
  const org = vault.me!.org;
  confirmType({
    title: `Decommission ${org}?`, body: "After a 7-day hold, nobody can sign in and every vault, folder, device and backup can be destroyed. Another Owner must approve first.", phrase: `decommission ${org}`, cta: C.btn.decommission, icon: "trash",
    then: () => needPasskey(C.btn.decommission, "Another Owner approves next", async () => {
      await post("/api/owner/decommission", { reason: "Decommission requested", passkey: await vault.actionProof("request.decommission", {}) });
      toast(C.toast.requestSent, "check");
    }),
  });
};
A.dzDecomCancel = () =>
  needPasskey("Cancel decommission", "", async () => {
    await post("/api/owner/decommission/cancel", { passkey: await vault.actionProof("decommission.cancel", {}) });
    await vault.refreshMe();
    toast("Decommission cancelled.", "check");
    render();
  });

A.dzExport = () =>
  confirmType({
    title: "Export the audit archive?", body: "You get a signed copy of every audit event to copy and store. It doesn't contain passwords.", phrase: "export audit archive", cta: C.btn.exportArchive, icon: "archive",
    then: async () => {
      const res = await fetch("/api/admin/audit/export", { credentials: "same-origin" });
      if (!res.ok) throw new ApiError(res.status, "export_failed");
      const text = await res.text();
      openM({ t: "export", text, n: text.trim().split("\n").length - 1 });
    },
  });

