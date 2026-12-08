// Recovery (docs/protocol.md §10): owner screen (setup ceremony, drill),
// custodian share pickup (member Security page), and /recover, used when no
// owner can sign in. The recovery key can only add an owner; it never
// decrypts anything. Shares and the rebuilt key stay in memory only.
import { ApiError, get, post, unb64 } from "../api";
import { A, authFrame, F, I, load, pageHead, reload, render, route, S } from "../app";
import { C } from "../copy";
import { decodeRoot, encodeRoot, hash32, type RootStatement } from "../crypto/directory";
import { inviteFragment, newBindingKey, verifyInviteMac } from "../crypto/invite";
import { combineShares, newRecoveryKey, recoveryInviteMessage, shareFingerprint, shareToWords, splitSeed, wordsToShare, ShareWordsError } from "../crypto/recovery";
import { s, wipe } from "../crypto/sodium";
import { $, av, bdg, esc, fieldErr, fmtTime, ic, rb, when } from "../ui/dom";
import { copyText, errorText, listState, needPasskey, toast, type ListState } from "../ui/ui";
import { vault } from "../vault";
import { tile } from "./admin";
import { expired, nameOf, people } from "./owner";

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

// ---------------- /owner/recovery ----------------
const picked = new Set<string>();

route("/owner/recovery", {
  area: "owner", name: "Recovery", needs: "unlocked",
  view: () => {
    people();
    const { st, d } = load<Json>("recovery", "/api/owner/recovery");
    const pend = ((load<Json>("approvalsPending", "/api/owner/approvals?status=pending").d?.requests as Json[]) ?? []).find((a) => a.kind === "recovery-setup" && !expired(a));
    const head = pageHead("Recovery", "Split recovery: any 2 of 3 custodians together can restore Owner access.") +
      `<div class="note warn">${ic("info")}<p><span class="b">Recovery restores organization control, not members' passwords.</span> <span class="mu">It can add a new Owner. It can't open any vault or folder, because those are encrypted to each member's own keys.</span></p></div>`;
    if (st !== "populated") return head + listState("users", st as ListState, () => "");
    const custs = d.custodians as Json[];
    const ready = custs.filter((c) => c.confirmedAt).length;
    const drillDue = !d.lastDrillAt || Date.now() / 1000 - d.lastDrillAt > 30 * 86400;
    const candidates = [...vault.people.values()].filter((p) => p.verified).sort((a, b) => (a.name || a.email).localeCompare(b.name || b.email));
    return head + `
 <div class="g4">${tile("Scheme", "2 of 3", d.active ? `<span class="mu">Set up ${esc(when(d.createdAt))}</span>` : '<span class="b">Not set up</span>', !d.active)}${tile("Custodians ready", `${ready} of ${custs.length || 3}`, ready === 3 ? `<span class="row">${ic("check", "s16")}All confirmed</span>` : '<span class="b">Waiting for share pickup</span>', d.active && ready < 3)}${tile("Last drill", d.lastDrillAt ? esc(when(d.lastDrillAt)) : "Never", d.lastDrillAt ? `<span class="mu">${esc(d.lastDrillResult === "passed" ? "Passed" : "Failed")}</span>` : '<span class="b">Due every 30 days</span>', d.active && drillDue)}${tile("Used for real", String(d.used), '<span class="mu">Every use alerts all Owners and Admins</span>')}</div>
 ${d.request ? `<div class="note warn" role="alert">${ic("alert")}<p class="t12"><span class="b">A recovery is in progress</span> (started ${esc(fmtTime(d.request.startedAt))}: ${esc(d.request.reason)}). Cancel it from the banner if nobody you trust started it.</p></div>` : ""}
 <section class="card ovh"><h2 class="t16 b cardhead2">Custodians</h2>${custs.length ? `<div class="ovx"><table class="stack dense"><thead><tr><th>Custodian</th><th>Role</th><th>Share</th><th>Status</th></tr></thead><tbody>${custs.map((c) => {
   const p = people().find((x) => x.id === c.userId);
   return `<tr><td data-l="Custodian"><span class="row gap10">${av(nameOf(c.userId))}<span class="b">${esc(nameOf(c.userId))}</span></span></td><td data-l="Role">${rb(p?.role ?? "member")}</td><td class="t12" data-l="Share">Share ${c.shareNo} · written down</td><td data-l="Status">${c.confirmedAt ? bdg(`Confirmed ${when(c.confirmedAt)}`, "so", "check") : bdg("Waiting for pickup", "ou", "clock")}</td></tr>`;
 }).join("")}</tbody></table></div>` : '<p class="t12 mu pad16">No custodians yet. The setup ceremony chooses three people and gives each one share.</p>'}</section>
 <div class="g3 ai-start">
  <section class="card pad col gap14"><h2 class="t16 b">Setup ceremony</h2>
   ${pend ? `<p class="t12">${ic("clock", "s16")} Waiting for another Owner to approve.</p>` : `<p class="t12 mu">Choose three custodians. This device makes the recovery key, splits it, and seals each share to one custodian. The key itself is never stored.${d.active ? " Running it again replaces the current shares." : ""}</p>
   <ul class="list">${candidates.map((p) => `<li><label class="row h44 gap10"><input type="checkbox" class="chk" data-c="cust" value="${p.id}" ${picked.has(p.id) ? "checked" : ""}>${esc(p.name || p.email)}</label></li>`).join("")}</ul>
   <button class="btn bp" data-a="ceremony" ${picked.size === 3 ? "" : "disabled"}>${C.btn.startCeremony} (${picked.size}/3)</button>`}</section>
  <section class="card pad col gap14"><h2 class="t16 b">Recovery drill</h2><p class="t12 mu">Two custodians type their share words here. The rebuilt key signs a fresh challenge the server checks, then it is thrown away. Nothing is unlocked.</p>
   <form class="col gap12" data-f="drill" novalidate><div><label class="lbl t12" for="dsh1">First custodian's share words</label><textarea id="dsh1" class="inp mono" rows="3" autocomplete="off" spellcheck="false"></textarea></div><div><label class="lbl t12" for="dsh2">Second custodian's share words</label><textarea id="dsh2" class="inp mono" rows="3" autocomplete="off" spellcheck="false"></textarea></div>${fieldErr("dsh", S.screen.drillErr)}<button class="btn bp" ${d.active ? "" : "disabled"}>${C.btn.runDrill}</button></form><p class="t12 mu">Typed on this device. Never sent anywhere.</p></section>
  <section class="dz pad col gap14"><h2 class="t16 b row">${ic("stop", "red")}Start recovery</h2><p class="t12 mu">Only when no Owner can sign in. It runs on the recovery page of the management address, needs no sign-in, gives everyone 15 minutes to cancel, then two custodians add a new Owner.</p><a class="btn bd as-start" href="/recover">${ic("stop")}Open the recovery page</a></section></div>`;
  },
});

I.cust = (t) => {
  if (t.checked) picked.add(t.value);
  else picked.delete(t.value);
  render();
};

A.ceremony = () => {
  const custodians = [...picked].map((id) => vault.person(id)!);
  needPasskey(C.btn.startCeremony, custodians.map((p) => p.name || p.email).join(", "), async () => {
    const k = newRecoveryKey();
    const shares = await splitSeed(k.seed);
    wipe(k.seed);
    const sealed = custodians.map((p, i) => ({ userId: p.id, sealed: s().crypto_box_seal(shares[i]!, p.boxPk), fingerprint: shareFingerprint(shares[i]!) }));
    for (const sh of shares) wipe(sh);
    const { statement, signature } = vault.proposeRoot(vault.chain!.head.owners, k.publicKey);
    await post("/api/owner/recovery/setup", { statement, signature, custodians: sealed, reason: "Set up split recovery", passkey: await vault.actionProof("request.recovery", {}) });
    picked.clear();
    toast("Recovery setup sent for approval. Custodians pick up their shares once it's approved.", "split");
    reload("recovery", "approvalsPending");
  });
};

/**
 * Re-renders to show an error without emptying the share boxes, so a typo
 * in one word doesn't mean retyping 44. The words stay only in the DOM fields
 * they were typed into.
 */
function renderKeeping(...ids: string[]): void {
  const kept = ids.map((id) => $<HTMLTextAreaElement>(`#${id}`)?.value ?? "");
  render();
  ids.forEach((id, i) => {
    const el = $<HTMLTextAreaElement>(`#${id}`);
    if (el) el.value = kept[i]!;
  });
}

F.drill = async (f) => {
  S.screen.drillErr = "";
  let a: Uint8Array, b: Uint8Array;
  try {
    a = wordsToShare($<HTMLTextAreaElement>("#dsh1", f)!.value);
    b = wordsToShare($<HTMLTextAreaElement>("#dsh2", f)!.value);
  } catch (e) {
    S.screen.drillErr = e instanceof ShareWordsError ? e.message : "Those words don't form a share.";
    return renderKeeping("dsh1", "dsh2");
  }
  const key = await combineShares([a, b]);
  wipe(a, b);
  const ch = await post<Json>("/api/owner/recovery/drill/begin");
  const sig = s().crypto_sign_detached(unb64(ch.challenge), key.privateKey);
  wipe(key.privateKey);
  const r = await post<Json>("/api/owner/recovery/drill/finish", { signature: sig });
  toast(r.result === "passed" ? C.toast.drillPassed : "Drill failed: those shares don't rebuild the recovery key.", r.result === "passed" ? "check" : "alert", 6000);
  reload("recovery");
};

// ---------------- custodian share pickup (member area) ----------------
export function custodianCard(): string {
  if (!vault.me?.custodianShareWaiting) return "";
  const shown = S.screen.share as { words: string; fp: string } | undefined;
  return `<section class="card pad col gap12 strongcard"><h2 class="t16 b row">${ic("split")}You are a recovery custodian</h2>
 <p class="t12 mu">An Owner chose you to hold one of three recovery shares. Two shares together can restore Owner access if both Owners are locked out. A share can't open anyone's passwords.</p>
 ${shown ? `<div class="sharewords mono b">${esc(shown.words)}</div><p class="t12"><span class="b">Write these 22 words on paper</span> and keep them somewhere safe and offline. They are shown only on this device, only now.</p>
  <form class="col gap12" data-f="shareConfirm" novalidate><div><label class="lbl" for="shfp">To confirm, type the share's fingerprint: <span class="mono">${esc(shown.fp)}</span></label><input id="shfp" class="inp mono mw440" autocomplete="off">${fieldErr("shfp", S.screen.shareErr)}</div><button class="btn bp as-start">I wrote it down</button></form>`
   : `<button class="btn bp as-start" data-a="showShare">${ic("eye")}Show my share</button>`}</section>`;
}

A.showShare = async () => {
  const r = await get<Json>("/api/me/recovery-share");
  if (!r.share) return void toast("No share waiting for you.", "info");
  const share = vault.openSealed(unb64(r.share.sealed));
  S.screen.share = { words: shareToWords(share), fp: shareFingerprint(share) };
  wipe(share);
  render();
};
F.shareConfirm = async (f) => {
  try {
    await post("/api/me/recovery-share/confirm", { fingerprint: $<HTMLInputElement>("#shfp", f)!.value });
    S.screen.share = undefined;
    await vault.refreshMe();
    toast("Share confirmed. The server copy is deleted; only your paper copy remains.", "check", 6000);
  } catch (e) {
    S.screen.shareErr = e instanceof ApiError && e.code === "fingerprint_mismatch" ? "That doesn't match. Check what you wrote down." : errorText(e);
  }
  render();
};

// ---------------- /recover (no sign-in; management address only) ----------------
interface Rec {
  step: number; // 1 reason, 2 notice, 3 shares, 4 new owner, 5 waiting for setup, 6 done
  id: string;
  noticeUntil: number;
  err: string;
  sk: Uint8Array | null;
  pk: Uint8Array | null;
  bk: Uint8Array | null;
  link: string;
  email: string;
  status: Json | null;
}
let rec: Rec = { step: 1, id: "", noticeUntil: 0, err: "", sk: null, pk: null, bk: null, link: "", email: "", status: null };
let recTimer = 0;

const STEPS = ["State the reason", "15-minute notice to everyone", "Two custodians enter shares", "Invite the new Owner", "New Owner sets up and is added"];

route("/recover", {
  area: "auth", name: "Recover owner access", needs: "none",
  view: () => {
    if (vault.listenerHint !== "mgmt" && vault.me?.listener !== "mgmt")
      return authFrame(`<section class="card mw520"><h1 id="pgh" tabindex="-1" class="t20 b">Recovery isn't available here</h1><p class="mu">Open the recovery page on the management address, over WireGuard.</p></section>`);
    const st = rec.status;
    const org = st?.org ?? vault.orgName;
    let body = "";
    if (rec.step === 1)
      body = `<form class="col gap16" data-f="recStart" novalidate><div><label class="lbl" for="rvr">Reason</label><select id="rvr" class="inp"><option>Both Owners lost their passkeys</option><option>An Owner left and the other is unreachable</option></select></div><button class="btn bd">${ic("stop")}${C.btn.startRecovery}</button></form>`;
    if (rec.step === 2) {
      const left = Math.max(0, rec.noticeUntil - Math.floor(Date.now() / 1000));
      body = `<p class="row b t12">${ic("clock", "s16")}Everyone signed in to management was alerted. Anyone can cancel in the next <span class="mono" id="reclfet">${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}</span>.</p><p class="t12 mu">Keep this page open. The next step unlocks when the notice ends.</p>`;
    }
    if (rec.step === 3)
      body = `<form class="col gap12" data-f="recShares" novalidate><div><label class="lbl t12" for="rs1">First custodian's share words</label><textarea id="rs1" class="inp mono" rows="3" autocomplete="off" spellcheck="false"></textarea></div><div><label class="lbl t12" for="rs2">Second custodian's share words</label><textarea id="rs2" class="inp mono" rows="3" autocomplete="off" spellcheck="false"></textarea></div>${fieldErr("rs", rec.err)}<button class="btn bd">Check both shares</button><p class="t12 mu">Typed on this device. Never sent anywhere.</p></form>`;
    if (rec.step === 4)
      body = `<form class="col gap12" data-f="recInvite" novalidate><p class="b row">${ic("check")}Shares match the organization's recovery key.</p><div><label class="lbl" for="rve">New Owner's work email</label><input id="rve" class="inp mono" placeholder="name@${esc(st?.emailDomain ?? "")}"></div><div><label class="lbl" for="rvp">Type <span class="mono">recover ${esc(org)}</span></label><input id="rvp" class="inp mono" autocomplete="off"></div>${fieldErr("rve", rec.err)}<button class="btn bd">${ic("key")}Create the new Owner's invite</button></form>`;
    if (rec.step === 5)
      body = `<p class="mu">Hand this link to <span class="mono b">${esc(rec.email)}</span> in person. It works once, for one hour. Keep this page open: once they finish setup, the recovery key signs them into the organization record.</p><div class="row gap8 codebox"><span class="mono t12 grow breakall linkpad">${esc(rec.link)}</span><button class="btn bs m4" data-a="recCopy">${ic("copy")}${C.btn.copy}</button></div><p class="row t12">${ic("clock", "s16")}Waiting for them to finish setup…</p>${fieldErr("rvw", rec.err)}`;
    if (rec.step === 6)
      body = `<p class="b row">${ic("check")}Recovery finished.</p><p class="t12 mu">${esc(rec.email)} is now an Owner. The recovery key was cleared: run a new setup ceremony with new custodians. No vault was opened.</p>`;
    return authFrame(`<section class="card mw520"><h1 id="pgh" tabindex="-1" class="t20 b row">${ic("stop", "red")}Recover Owner access</h1><p class="t12 mu">Only when no Owner can sign in. Every step unlocks after the one before it, and every step is in the audit log.</p>
 <ol class="list">${STEPS.map((x, i) => `<li class="row ai-center${i + 1 > rec.step ? " dim" : ""}"><span class="av av24 ${i + 1 < rec.step ? "inv" : i + 1 === rec.step ? "cur" : "dash"}">${i + 1 < rec.step ? ic("check", "s16") : i + 1 > rec.step ? ic("lock", "s16") : i + 1}</span><span>${x}</span></li>`).join("")}</ol>${body}</section>`);
  },
  after: () => {
    clearInterval(recTimer);
    if (rec.step === 2 || rec.step === 5) recTimer = window.setInterval(recPoll, rec.step === 2 ? 1000 : 3000);
  },
});

let ticks = 0;
async function recPoll(): Promise<void> {
  if (rec.step === 2) {
    const left = rec.noticeUntil - Math.floor(Date.now() / 1000);
    const el = $("#reclfet");
    if (el) el.textContent = `${Math.floor(Math.max(0, left) / 60)}:${String(Math.max(0, left) % 60).padStart(2, "0")}`;
    if (++ticks % 5 !== 0) return; // the server decides when the notice is over; ask it every 5 s
  }
  try {
    rec.status = await get<Json>(`/api/recovery/${rec.id}`);
  } catch (e) {
    clearInterval(recTimer);
    rec = { ...rec, step: 1, err: e instanceof ApiError && e.code === "not_found" ? "This recovery was cancelled." : errorText(e) };
    wipe(rec.sk, rec.bk);
    return render();
  }
  if (rec.step === 2 && rec.status.ready) {
    rec.step = 3;
    return render();
  }
  if (rec.step === 5 && rec.status.newOwner?.userId && rec.status.newOwner.signPk) await recFinish();
}

F.recStart = async (f) => {
  const r = await post<Json>("/api/recovery/start", { reason: $<HTMLSelectElement>("#rvr", f)!.value });
  rec.id = r.id;
  rec.noticeUntil = r.noticeUntil;
  rec.status = await get<Json>(`/api/recovery/${rec.id}`);
  rec.step = rec.status.ready ? 3 : 2;
  render();
};

function headRoot(): { root: RootStatement; hash: Uint8Array; genesis: Uint8Array } {
  const roots = (rec.status.roots as Json[]).filter((r) => r.complete).map((r) => unb64(r.statement));
  const last = roots[roots.length - 1]!;
  return { root: decodeRoot(last), hash: hash32(last), genesis: hash32(roots[0]!) };
}

F.recShares = async (f) => {
  rec.err = "";
  try {
    const a = wordsToShare($<HTMLTextAreaElement>("#rs1", f)!.value), b = wordsToShare($<HTMLTextAreaElement>("#rs2", f)!.value);
    const key = await combineShares([a, b]);
    wipe(a, b);
    const want = headRoot().root.recoveryPk;
    if (!want || !s().memcmp(key.publicKey, want)) {
      wipe(key.privateKey);
      rec.err = "These shares don't rebuild this organization's recovery key.";
    } else {
      rec.sk = key.privateKey;
      rec.pk = key.publicKey;
      rec.step = 4;
    }
  } catch (e) {
    rec.err = e instanceof ShareWordsError ? e.message : "Those words don't form a share.";
  }
  if (rec.step === 3) renderKeeping("rs1", "rs2");
  else render();
};

F.recInvite = async (f) => {
  const org = rec.status.org;
  const email = $<HTMLInputElement>("#rve", f)!.value.trim().toLowerCase();
  if ($<HTMLInputElement>("#rvp", f)!.value !== `recover ${org}`) {
    rec.err = C.err.phrase;
    return render();
  }
  rec.bk = newBindingKey();
  const bkHash = hash32(rec.bk);
  const sig = s().crypto_sign_detached(recoveryInviteMessage(rec.id, email, bkHash), rec.sk!);
  try {
    const r = await post<{ token: string }>(`/api/recovery/${rec.id}/invite`, { email, bkHash, signature: sig });
    rec.email = email;
    rec.link = `${rec.status.publicOrigin}/i#${inviteFragment(r.token, rec.bk, headRoot().genesis)}`;
    rec.step = 5;
    rec.err = "";
  } catch (e) {
    rec.err = errorText(e);
  }
  render();
};
A.recCopy = () => copyText(rec.link, "link");

/** The new Owner finished setup: check their invite MAC, then sign them into root n+1. */
async function recFinish(): Promise<void> {
  clearInterval(recTimer);
  const n = rec.status.newOwner;
  const box = unb64(n.boxPk), sign = unb64(n.signPk);
  if (!n.inviteMac || !verifyInviteMac(unb64(n.inviteMac), rec.bk!, n.userId, n.email, box, sign)) {
    rec.err = "The new Owner's keys don't match the invite. Nothing was signed. Start again.";
    return render();
  }
  const h = headRoot();
  const statement = encodeRoot({ seq: h.root.seq + 1, prevHash: h.hash, owners: [...h.root.owners, { userId: n.userId, signPk: sign }], recoveryPk: null, issuedAt: Math.floor(Date.now() / 1000) });
  try {
    await post(`/api/recovery/${rec.id}/complete`, { statement, signature: s().crypto_sign_detached(statement, rec.sk!) });
    rec.step = 6;
  } catch (e) {
    rec.err = errorText(e);
  }
  wipe(rec.sk, rec.bk);
  rec.sk = rec.bk = null;
  render();
}

