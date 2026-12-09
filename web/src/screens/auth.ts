// Before the vault opens: sign in, first-time setup, organization setup
// (founding owners), unlock, and the full-screen states.
import { ApiError, post, unb64 } from "../api";
import { A, afterUnlock, authFrame, F, go, I, pageHead, render, route, S } from "../app";
import { C, LOCKED_NOTE_DRAFT } from "../copy";
import { fingerprint, hash32, verifyChain, ZERO_HASH } from "../crypto/directory";
import { newId } from "../crypto/entry";
import { inviteMac, parseInviteFragment, type InviteLink } from "../crypto/invite";
import { deriveKek, generateUserKeys, kdfDefault, kdfFallback, newRecoveryCode, newSalt, sealBundle, type KdfParams, type UserPublic, type UserSecrets, wipeSecrets } from "../crypto/keys";
import { s, wipe } from "../crypto/sodium";
import { checkMasterPassword, meterReading } from "../generator/masterPassword";
import { strengthLabel } from "../generator/generate";
import { $, av, bdg, esc, fieldErr, ic, meter, rb } from "../ui/dom";
import { copyText, errorText, errorToast, needPasskey, toast } from "../ui/ui";
import { vault } from "../vault";
import { createPasskey, passkeyKind, usePasskey } from "../webauthn";

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

// ---------------- /signin ----------------
route("/signin", {
  area: "auth", name: "Sign in", needs: "none",
  view: () => authFrame(`<section class="card" aria-labelledby="pgh">
 <span class="iconbox56">${ic("key", "s32")}</span>
 <div class="col gap6"><h1 id="pgh" tabindex="-1" class="t28 b">Sign in</h1><p class="mu">${esc(vault.me?.org ?? vault.orgName)} password vault</p></div>
 <button class="btn bp wide btnlg" data-a="signin">${ic("key")}${C.btn.signin}</button>
 <div class="note">${ic("laptop")}<div class="col gap4"><p class="b">Access needs an enrolled device</p><p class="t12 mu">Use the passkey on this computer, your phone or a security key. There is no username and password form.</p></div></div>
 <div class="row wrap sp"><a class="lk" href="/setup">${C.btn.invite}</a><a class="lk t12 fw4" href="/state/device">This device isn't enrolled</a></div></section>`),
});

A.signin = () =>
  needPasskey("Sign in to SteelPass", location.host, async () => {
    const b = await post<Json>("/api/auth/login/begin");
    try {
      await post("/api/auth/login/finish", { ceremony: b.ceremony, credential: await usePasskey(b.options) });
    } catch (e) {
      if (e instanceof ApiError && e.code === "device_not_enrolled") {
        S.screen.deviceId = e.extra.deviceId;
        setTimeout(() => go("/state/device"), 0);
        return;
      }
      if (e instanceof ApiError && e.code === "lockdown") throw new ApiError(403, "lockdown");
      throw e;
    }
    await vault.refreshMe();
    setTimeout(() => go(vault.me!.user.status === "setup_incomplete" ? "/setup" : "/unlock"), 450);
  });

// ---------------- /i (invite link) ----------------
// The link's fragment never reaches the server. Read it, keep it in memory,
// and take it out of the address bar at once.
let invite: { link: InviteLink; info: Json | null } | null = null;

route("/i", {
  area: "auth", name: "Invite", needs: "none",
  view: () => authFrame(`<section class="card"><p class="mu">Opening your invite…</p></section>`),
  after: () => {
    try {
      invite = { link: parseInviteFragment(location.hash), info: null };
    } catch {
      invite = null;
    }
    history.replaceState(null, "", "/setup");
    resetSetup();
    render();
  },
});

// ---------------- /setup ----------------
const SL = ["Confirm invite", "Master password", "Passkey", "Backup passkey"];

interface SetupState {
  step: number;
  err: string;
  errf: string;
  show: boolean;
  ack: boolean;
  busy: boolean;
  userId: string;
  pub: UserPublic | null;
  sec: UserSecrets | null;
  bundle: { wrappedMp: Uint8Array; saltMp: Uint8Array; wrappedRc: Uint8Array; saltRc: Uint8Array; kdf: KdfParams; rcKdf: KdfParams } | null;
  recovery: string;
  mp: string; // kept only until the keys are made, so a validation error doesn't clear the fields
  mp2: string;
}

let st: SetupState;
function resetSetup(): void {
  if (st?.sec) wipeSecrets(st.sec);
  st = { step: 0, err: "", errf: "", show: false, ack: false, busy: false, userId: "", pub: null, sec: null, bundle: null, recovery: "", mp: "", mp2: "" };
}
resetSetup();

const stepper = (cur: number, labels: string[]) =>
  `<div class="col gap6"><div class="step" aria-hidden="true">${labels.map((_, i) => `<i class="${i < cur ? "d" : i === cur ? "c" : ""}"></i>`).join("")}</div><p class="t12"><span class="b">${cur < labels.length ? `Step ${cur + 1} of ${labels.length}: ${labels[cur]}` : `All ${labels.length} steps done`}</span></p></div>`;

/** Words an attacker tries first for this person: the org name and email parts. */
const personalWords = (): string[] => {
  const info = invite?.info;
  return info ? [info.org, ...String(info.email).split(/[@.]/)] : [];
};

const mpMeter = (pw: string) => {
  const { bits, guessable } = meterReading(pw, personalWords());
  const label = guessable ? "Too guessable" : `${bits} bits · ${strengthLabel(bits)}`;
  return `${meter(bits)}<p class="t12 row sp mt6"><span>Strength</span><span class="mono b">${pw ? label : "Start typing"}</span></p>`;
};

route("/setup", {
  area: "auth", name: "First-time setup", needs: "none",
  view: () => {
    // Someone who registered one passkey and came back: continue at the backup step.
    if (vault.me?.user.status === "setup_incomplete" && st.step < 3) st.step = 3;
    if (!invite && st.step === 0) {
      return authFrame(`<section class="card mw520"><h1 id="pgh" tabindex="-1" class="t20 b">Open your invite link</h1><p class="mu">Your admin sent you a link. Open it on this device to start. It works once.</p><a class="lk" href="/signin">Back to sign-in</a></section>`);
    }
    const info = invite?.info;
    let b = "";
    if (st.step === 0)
      b = info
        ? `<h1 id="pgh" tabindex="-1" class="t20 b">Confirm your invite</h1><p class="mu">${esc(info.invitedBy || "Your organization")} invited you to the ${esc(info.org)} vault.</p>
  <dl class="kv kv110 boxline"><dt>Email</dt><dd class="mono">${esc(info.email)}</dd><dt>Role</dt><dd>${rb(info.role === "owner" ? "owner" : "member")}</dd><dt>Link expires</dt><dd class="mono">${esc(left(info.expiresAt))}</dd></dl>
  <div class="row wrap gap12"><button class="btn bp grow" data-a="setupNext">${C.btn.acceptInvite}</button><a class="btn bs" href="/signin">This isn't me</a></div>`
        : st.err
          ? `<h1 id="pgh" tabindex="-1" class="t20 b">This invite can't be used</h1><p class="mu">${esc(st.err)}</p><a class="lk" href="/signin">Back to sign-in</a>`
          : `<p class="mu">Checking your invite…</p>`;
    if (st.step === 1)
      b = `<h1 id="pgh" tabindex="-1" class="t20 b">Create your master password</h1><p class="mu">It unlocks your vault on every device. It never leaves this device.</p>
  <form class="col gap16" data-f="setupMp" novalidate>
  <div><label class="lbl" for="mp1">Master password</label><div class="fw"><input id="mp1" class="inp mono ${st.errf === "mp" ? "err" : ""}" type="${st.show ? "text" : "password"}" value="${esc(st.mp)}" data-i="mp" autocomplete="new-password" aria-describedby="mpm"><span class="inr"><button type="button" class="btn bg ib" data-a="setupShow" aria-label="${st.show ? "Hide" : "Show"} password">${ic(st.show ? "eyeoff" : "eye")}</button></span></div>
   <div id="mpm" class="mt8">${mpMeter(st.mp)}</div>${st.errf === "mp" ? fieldErr("mp1", st.err) : ""}</div>
  <div><label class="lbl" for="mp2">Type it again</label><input id="mp2" class="inp mono ${st.errf === "mp2" ? "err" : ""}" type="password" value="${esc(st.mp2)}" data-i="mp2" autocomplete="new-password">${st.errf === "mp2" ? fieldErr("mp2", st.err) : ""}</div>
  <div class="note warn">${ic("alert")}<div class="col gap4"><p class="b">Nobody can recover this password</p><p class="t12 mu">Not your admin, not the Owners. If you forget it and lose your recovery info, your saved passwords are gone.</p></div></div>
  <label class="row h44 gap12"><input type="checkbox" class="chk" id="mpack" data-c="mpack" ${st.ack ? "checked" : ""}>I understand nobody can reset it for me</label>${st.errf === "ack" ? fieldErr("mpack", st.err) : ""}
  <div class="row gap12"><button type="button" class="btn bs" data-a="setupBack">${C.btn.back}</button><button class="btn bp grow" ${st.busy ? "disabled" : ""}>${st.busy ? "Preparing your keys…" : C.btn.createMp}</button></div></form>`;
    if (st.step === 2 || st.step === 3)
      b = `<h1 id="pgh" tabindex="-1" class="t20 b">${st.step === 2 ? "Register your passkey" : "Register a backup passkey"}</h1><p class="mu">${st.step === 2 ? "This device becomes enrolled. You will sign in with it, not a username." : "Required. If this device is lost, the backup is your way back in."}</p>
  <div class="row gap14 boxline">${ic(st.step === 2 ? "laptop" : "key", "s24")}<div class="col"><span class="b">${st.step === 2 ? "This computer" : "Security key or phone"}</span><span class="t12 mu">${st.step === 2 ? "Uses this device's passkey (fingerprint, face or PIN)" : "Plug in a key, or scan a code with your phone"}</span></div></div>
  ${st.step === 3 ? `<div class="row gap10">${bdg("Passkey 1 registered", "so", "check")}${bdg("Backup required", "re", "alert")}</div>` : ""}
  ${st.err ? `<p class="help e">${ic("x", "s16")}${esc(st.err)}</p>` : ""}
  <div class="row gap12">${st.step === 2 ? `<button class="btn bs" data-a="setupBack">${C.btn.back}</button>` : ""}<button class="btn bp grow" data-a="setupPk">${ic("key")}${st.step === 2 ? C.btn.registerPk : C.btn.registerBackup}</button></div>${st.step === 3 ? '<p class="t12 mu">You can\'t skip this step. Two passkeys are required.</p>' : ""}`;
    if (st.step === 4)
      b = `<span class="av av56 inv">${ic("check", "s32")}</span><h1 id="pgh" tabindex="-1" class="t20 b">Your vault is ready</h1><p class="mu">Master password set and two passkeys registered.</p>
  ${st.recovery ? `<div class="note warn">${ic("download")}<div class="col gap4"><p class="b">Save your recovery info</p><p class="t12 mu">Your account ID and recovery code. Print it or keep it offline. Nobody can generate it again.</p></div></div>
  <button class="btn bs wide" data-a="copyRecovery">${ic("copy")}${C.btn.downloadRecovery}</button>` : ""}<button class="btn bp wide" data-a="setupDone">${C.btn.finish}</button>`;
    return authFrame(`<section class="card mw520">${stepper(st.step, SL)}${b}</section>`);
  },
  after: () => {
    if (invite && !invite.info && !st.err) {
      post<Json>("/api/setup/redeem", { token: invite.link.token })
        .then((info) => {
          if (invite) invite.info = info;
          render();
        })
        .catch((e) => {
          st.err = e instanceof ApiError && e.code === "invite_invalid" ? "The link is used, expired, revoked, or meant for another person. Ask your admin for a new one." : errorText(e);
          render();
        });
    }
  },
});

/** "eric.habimana@org" → "Eric Habimana" (the design has no name field at setup). */
export const nameFromEmail = (email: string): string =>
  email.split("@")[0]!.split(/[._-]+/).filter(Boolean).map((w) => w[0]!.toUpperCase() + w.slice(1)).join(" ");

const left = (unix: number) => {
  const sec = Math.max(0, unix - Date.now() / 1000);
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} m`;
};

A.setupNext = () => {
  st.step = 1;
  st.err = st.errf = "";
  render();
};
A.setupBack = () => {
  st.step = Math.max(0, st.step - 1);
  st.err = st.errf = "";
  render();
};
A.setupShow = () => {
  st.show = !st.show;
  render();
};
I.mp = (t) => {
  st.mp = t.value;
  $("#mpm")!.innerHTML = mpMeter(t.value);
};
I.mp2 = (t) => {
  st.mp2 = t.value;
};
I.mpack = (t) => {
  st.ack = t.checked;
};

/**
 * Master password step: check it, then make the keys and seal the bundle
 * twice (master password and recovery code). The password itself is not
 * kept; only the sealed bundles wait in memory for the passkey step.
 */
F.setupMp = async (f) => {
  const mp = st.mp;
  const mp2 = st.mp2;
  void f;
  const info = invite!.info!;
  st.err = st.errf = "";
  const problem = checkMasterPassword(mp, personalWords());
  if (problem) [st.err, st.errf] = [C.err[problem], "mp"];
  else if (mp !== mp2) [st.err, st.errf] = [C.err.mpMatch, "mp2"];
  else if (!st.ack) [st.err, st.errf] = ["Tick the box to confirm you understand.", "ack"];
  if (st.err) {
    render();
    $<HTMLElement>({ mp: "#mp1", mp2: "#mp2", ack: "#mpack" }[st.errf]!)?.focus();
    return;
  }
  st.busy = true;
  render();
  await new Promise((r) => setTimeout(r, 30)); // let the busy state paint before Argon2 runs
  let genesis: Uint8Array = ZERO_HASH;
  if (invite!.link.bk) {
    // Pin the organization: the first root must match the link's prefix, and the chain must verify.
    const roots = (info.roots as Json[]).filter((r) => r.complete).map((r) => ({ statement: unb64(r.statement), signatures: Object.fromEntries(Object.entries(r.signatures as Record<string, string>).map(([k, v]) => [k, unb64(v)])) }));
    const g = roots[0] ? hash32(roots[0].statement) : null;
    if (!g || !s().memcmp(g.subarray(0, 16), invite!.link.genesisPrefix!)) {
      st.busy = false;
      st.err = "This invite link doesn't match this organization. Ask your admin for a new one.";
      st.step = 0;
      invite!.info = null;
      render();
      return;
    }
    verifyChain(roots, g);
    genesis = g;
  }
  const keys = generateUserKeys(genesis);
  st.pub = keys.pub;
  st.sec = keys.secrets;
  st.userId = newId();
  const saltMp = newSalt();
  const saltRc = newSalt();
  let kdf = kdfDefault();
  let kek: Uint8Array;
  try {
    kek = deriveKek(mp, saltMp, kdf);
  } catch {
    kdf = kdfFallback(); // this device couldn't spare 256 MiB
    kek = deriveKek(mp, saltMp, kdf);
  }
  const rc = newRecoveryCode();
  const rcKdf = kdfFallback(); // the recovery code is 128 random bits; Argon2 adds little
  const rcKek = deriveKek(rc.bytes, saltRc, rcKdf);
  st.bundle = { wrappedMp: sealBundle(kek, st.userId, "mp", keys.secrets), saltMp, wrappedRc: sealBundle(rcKek, st.userId, "rc", keys.secrets), saltRc, kdf, rcKdf };
  wipe(kek, rcKek, rc.bytes);
  st.mp = st.mp2 = "";
  st.recovery = `SteelPass recovery · ${info.org} · account ${st.userId} · code ${rc.text}`;
  st.busy = false;
  st.step = 2;
  render();
};

A.setupPk = () =>
  needPasskey(st.step === 2 ? "Register a passkey on this computer" : "Register a backup passkey", "", async () => {
    if (st.step === 2) {
      const tok = invite!.link.token;
      const b = await post<Json>("/api/setup/register/begin", { token: tok });
      const credential = await createPasskey(b.options);
      const k = st.bundle!;
      await post("/api/setup/register/finish", {
        ceremony: b.ceremony, token: tok, userId: st.userId, name: nameFromEmail(invite!.info.email), passkeyName: "This device", passkeyKind: passkeyKind(credential), credential,
        keys: { boxPk: st.pub!.boxPk, signPk: st.pub!.signPk, wrappedMp: k.wrappedMp, saltMp: k.saltMp, kdfOps: k.kdf.ops, kdfMem: k.kdf.mem, wrappedRc: k.wrappedRc, saltRc: k.saltRc, rcOps: k.rcKdf.ops, rcMem: k.rcKdf.mem },
        inviteMac: invite!.link.bk ? inviteMac(invite!.link.bk, st.userId, invite!.info.email, st.pub!.boxPk, st.pub!.signPk) : undefined,
      });
      if (invite!.link.bk) wipe(invite!.link.bk);
      st.step = 3;
    } else {
      const b = await post<Json>("/api/me/passkeys/begin");
      const credential = await createPasskey(b.options);
      await post("/api/me/passkeys/finish", { ceremony: b.ceremony, name: "Backup passkey", kind: passkeyKind(credential), credential });
      st.step = 4;
    }
    st.err = "";
    setTimeout(render, 450);
  });

A.copyRecovery = () => copyText(st.recovery, "");

A.setupDone = async () => {
  await vault.refreshMe();
  if (st.sec && st.pub) vault.adopt(vault.me!.user.id, st.pub, st.sec); // no second master-password prompt right after setup
  st.sec = null; // now owned by the vault, which wipes it on lock
  st.recovery = "";
  invite = null;
  if (!vault.me!.orgReady) return go("/setup/organization");
  await vault.load();
  resetSetup();
  go("/vault");
};

// ---------------- /setup/organization (founding owners, P6) ----------------
route("/setup/organization", {
  area: "auth", name: "Organization setup", needs: "session",
  view: () => {
    if (!vault.unlocked) return authFrame(`<section class="card"><p class="mu">Unlock first.</p><a class="btn bp" href="/unlock">${C.btn.unlock}</a></section>`);
    const g = S.screen.genesis as { owners: Json[]; signedByMe: boolean } | undefined;
    if (!g) return authFrame(`<section class="card mw520"><p class="mu">Loading…</p></section>`);
    const others = g.owners.filter((o) => o.id !== vault.me!.user.id);
    const fpBlock = (p: Json) => `<div class="fpgrid mono b t16" aria-label="Fingerprint ${fingerprint(p.id, p.boxPk, p.signPk).join(" ")}">${fingerprint(p.id, p.boxPk, p.signPk).map((x) => `<span>${x}</span>`).join("")}</div>`;
    return authFrame(`<section class="card mw520"><h1 id="pgh" tabindex="-1" class="t20 b">Finish setting up ${esc(vault.me!.org)}</h1>
  <p class="mu">You are a founding Owner. Before anyone else joins, both Owners check each other's key fingerprint in person and sign the organization record.</p>
  <div class="col gap8"><span class="b">Your fingerprint</span>${fpBlock({ id: vault.me!.user.id, ...myKeys() })}</div>
  ${others.length === 0 ? `<div class="note">${ic("clock")}<p class="t12">Waiting for the other founding Owner to finish their setup.</p></div><button class="btn bs" data-a="genRefresh">${ic("refresh")}${C.btn.retry}</button>`
    : others.map((o) => `<div class="col gap8"><span class="b">${esc(o.name || o.email)}'s fingerprint</span>${fpBlock(o)}<p class="t12 mu">All 8 groups must match what ${esc(o.name || o.email)} reads from their screen.</p></div>`).join("") +
      (g.signedByMe ? `<div class="note">${ic("clock")}<p class="t12">You signed. Waiting for the other Owner to sign.</p></div><button class="btn bs" data-a="genRefresh">${ic("refresh")}${C.btn.retry}</button>`
        : `<label class="row h44 gap12"><input type="checkbox" class="chk" id="genok" data-c="genok">We compared fingerprints in person and they match</label><button class="btn bp" id="gengo" data-a="genSign" disabled>${ic("key")}Sign organization record</button>`)}
  </section>`);
  },
  after: () => {
    if (vault.unlocked && !S.screen.genesis) void loadGenesis();
  },
});

const myKeys = () => {
  const p = vault.person(vault.me!.user.id);
  return p ? { boxPk: p.boxPk, signPk: p.signPk } : { boxPk: new Uint8Array(32), signPk: new Uint8Array(32) };
};

async function loadGenesis(): Promise<void> {
  try {
    await vault.refreshMe();
    if (vault.me!.orgReady) {
      await vault.load();
      return go("/vault", true);
    }
    const g = await vault.genesisState();
    for (const o of g.owners) if (!vault.people.has(o.id)) vault.people.set(o.id, o);
    S.screen.genesis = g;
  } catch (e) {
    errorToast(e);
  }
  render();
}

A.genRefresh = () => {
  S.screen.genesis = undefined;
  void loadGenesis();
};
I.genok = (t) => {
  $<HTMLButtonElement>("#gengo")!.disabled = !t.checked;
};
A.genSign = async () => {
  const g = S.screen.genesis as { owners: Json[] };
  const complete = await vault.signGenesisRoot(g.owners);
  toast(complete ? "Organization record signed by both Owners." : "Signed. Waiting for the other Owner.", "check");
  S.screen.genesis = undefined;
  await loadGenesis();
};

// ---------------- /unlock ----------------
// Unlock attempts are limited on this device only (decision A13).
const MAX_TRIES = 5;
const WAIT_MS = 5 * 60_000;
const ul = { err: "", show: false, busy: false, fails: 0, waitUntil: 0 };

route("/unlock", {
  area: "auth", name: "Unlock vault", needs: "session",
  view: () => {
    const me = vault.me!;
    const waiting = Date.now() < ul.waitUntil;
    const mins = Math.round((me.policy.idleSeconds ?? 900) / 60);
    return authFrame(`<section class="card" aria-labelledby="pgh">
 <div class="row gap14">${av(me.user.name || me.user.email, 48)}<div class="col"><h1 id="pgh" tabindex="-1" class="t20 b">${S.autoLocked ? "Vault locked" : "Unlock your vault"}</h1><span class="t12 mu">${esc(me.user.name)} · ${esc(me.user.email)}</span></div></div>
 ${S.autoLocked ? `<div class="note">${ic("clock")}<p class="t12"><span class="b">Locked after ${mins} minutes without activity.</span> ${S.screen.clipCleared ? "Your clipboard was cleared. " : ""}${LOCKED_NOTE_DRAFT}</p></div>` : `<div class="note">${ic("check")}<p class="t12">Signed in with your passkey${me.device ? ` on ${esc(me.device)}` : ""}.</p></div>`}
 <form class="col gap16" data-f="unlock" novalidate><div><label class="lbl" for="ulp">Master password</label><div class="fw"><input id="ulp" class="inp mono ${ul.err ? "err" : ""}" type="${ul.show ? "text" : "password"}" autocomplete="current-password" aria-describedby="ulp-e" ${waiting || ul.busy ? "disabled" : ""}><span class="inr"><button type="button" class="btn bg ib" data-a="ulShow" aria-label="${ul.show ? "Hide" : "Show"} password">${ic(ul.show ? "eyeoff" : "eye")}</button></span></div>${fieldErr("ulp", waiting ? "Too many wrong attempts. Try again in 5 minutes." : ul.err)}</div>
 <button class="btn bp wide btnlg" ${waiting || ul.busy ? "disabled" : ""}>${ic("unlock")}${ul.busy ? "Unlocking…" : C.btn.unlock}</button></form>
 <div class="row sp wrap"><button class="lk" data-a="signout">${C.btn.signout}</button></div></section>`);
  },
  after: () => {
    if (vault.unlocked && vault.loaded) go(afterUnlock(), true);
  },
});

A.ulShow = () => {
  ul.show = !ul.show;
  render();
};

F.unlock = async (f) => {
  const input = $<HTMLInputElement>("#ulp", f)!;
  const mp = input.value;
  if (!mp) {
    ul.err = "Enter your master password.";
    render();
    return;
  }
  ul.busy = true;
  ul.err = "";
  render();
  await new Promise((r) => setTimeout(r, 30));
  try {
    await vault.unlock(mp);
    ul.fails = 0;
    ul.busy = false;
    S.autoLocked = false;
    void post("/api/me/unlock-event", { ok: true }).catch(() => {});
    // The re-render on unlock may already have moved on (the after hook below).
    if (location.pathname === "/unlock") go(vault.me!.orgReady ? afterUnlock() : "/setup/organization", true);
  } catch (e) {
    ul.busy = false;
    if (e instanceof ApiError) {
      ul.err = errorText(e);
    } else {
      ul.fails++;
      void post("/api/me/unlock-event", { ok: false }).catch(() => {});
      const leftTries = MAX_TRIES - ul.fails;
      if (leftTries <= 0) {
        ul.waitUntil = Date.now() + WAIT_MS;
        ul.fails = 0;
        setTimeout(render, WAIT_MS + 100);
      }
      ul.err = `That master password is wrong. ${Math.max(leftTries, 0)} attempts left before a 5-minute wait.`;
    }
    render();
    $<HTMLInputElement>("#ulp")?.focus();
  }
};

// ---------------- states ----------------
route("/state/expired", {
  area: "auth", name: "Session expired", needs: "none",
  view: () => authFrame(`<section class="card ta-center ai-center">${ic("clock", "s32")}<h1 id="pgh" tabindex="-1" class="t20 b">Your session expired</h1><p class="mu">Sign in again with your passkey. ${LOCKED_NOTE_DRAFT}</p><a class="btn bp" href="/signin">${C.btn.signin}</a></section>`),
});

route("/state/device", {
  area: "auth", name: "Device not enrolled", needs: "none",
  view: () => authFrame(`<section class="card ta-center ai-center">${ic("laptop", "s32")}<h1 id="pgh" tabindex="-1" class="t20 b">This device isn't enrolled</h1><p class="mu">SteelPass only opens on devices your admin has approved. Send them this device ID.</p>${S.screen.deviceId ? `<div class="row gap8 codebox"><span class="mono b">${esc(S.screen.deviceId)}</span><button class="btn bg ib" data-a="copyDev" aria-label="Copy device ID">${ic("copy")}</button></div>` : `<p class="t12 mu">No device certificate was presented. Ask your admin to install one.</p>`}<a class="lk" href="/signin">Back to sign-in</a></section>`),
});
A.copyDev = () => copyText(S.screen.deviceId ?? "", "");

const notFound = () =>
  pageHead("Page not found", "", "", "/404") +
  `<div class="card pad col gap14 mw640"><span class="mono b t28 codebadge">404</span><p class="mu">This password or page doesn't exist. It may have been deleted, or moved to a folder you can't see.</p><a class="btn bs as-start" href="/vault">Back to my vault</a></div>`;
export { notFound };

route("/state/denied", {
  area: "doc", name: "Access denied", needs: "session",
  view: () => pageHead("Access denied", "", "", "/403") + `<div class="card pad col gap14 mw640"><span class="mono b t28 codebadge red">403</span><p class="mu">Management is for Admins and Owners. Your role is Member.</p><a class="btn bs as-start" href="/vault">Back to my vault</a></div>`,
});

route("/404", { area: "member", name: "Not found", needs: "none", view: notFound });

