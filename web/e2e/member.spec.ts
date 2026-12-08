// Member area in a real browser: real WebAuthn (Chromium virtual
// authenticator against go-webauthn), real client crypto, real server.
import { expect, test, type BrowserContext, type CDPSession, type Page } from "@playwright/test";

const CTL = "http://localhost:8793";
const SHOTS = process.env.SP_SHOTS ?? "";

async function shot(page: Page, name: string) {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
}

interface Person {
  email: string;
  mp: string;
  ctx: BrowserContext;
  page: Page;
  cdp: CDPSession;
  auth: string;
}

async function authenticator(cdp: CDPSession, transport: "internal" | "usb"): Promise<string> {
  const r = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport, hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return r.authenticatorId;
}

async function person(browser: import("@playwright/test").Browser, email: string): Promise<Person> {
  const ctx = await browser.newContext({ baseURL: "http://localhost:8791" });
  // Stand-in for the Cloudflare Access login cookie (see e2e_server_test.go).
  await ctx.addCookies([{ name: "dev_access", value: email, domain: "localhost", path: "/" }]);
  await ctx.grantPermissions(["clipboard-read", "clipboard-write"]);
  // Pages may not read the clipboard (Permissions-Policy clipboard-read=()),
  // so the test records what the app writes instead.
  await ctx.addInitScript(() => {
    const w = navigator.clipboard.writeText.bind(navigator.clipboard);
    navigator.clipboard.writeText = (t: string) => {
      (window as unknown as { __copied: string }).__copied = t;
      return w(t);
    };
  });
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const auth = await authenticator(cdp, "internal");
  return { email, mp: `harbor lantern quiet 82 Mosaic ${email.length}`, ctx, page, cdp, auth };
}

async function usePasskey(page: Page) {
  await page.getByRole("button", { name: "Use passkey" }).click();
  await expect(page.getByText("Passkey verified")).toBeVisible();
  await expect(page.locator("#modal.on")).toHaveCount(0);
}

async function setup(p: Person, token: string) {
  const { page } = p;
  await page.goto(`/i#${token}`);
  await expect(page.getByRole("heading", { name: "Confirm your invite" })).toBeVisible();
  await expect(page).toHaveURL(/\/setup$/); // fragment taken out of the address bar
  await shot(page, "setup-1-confirm");
  await page.getByRole("button", { name: "Accept invite" }).click();

  await page.locator("#mp1").fill("Password1234!!xy"); // looks strong by character classes, but blocklisted
  await page.locator("#mp2").fill("Password1234!!xy");
  await page.locator("#mpack").check();
  await page.getByRole("button", { name: "Set master password" }).click();
  await expect(page.getByText(/Too guessable: it contains a keyboard or alphabet run/)).toBeVisible(); // says why
  await expect(page.locator("#mpm").getByText("Too guessable", { exact: true })).toBeVisible(); // meter agrees
  await expect(page.locator("#mp1")).toHaveValue("Password1234!!xy"); // kept after the error
  // Part of their own email: refused, and the message says so.
  const local = p.email.split("@")[0].split(".")[0];
  await page.locator("#mp1").fill(`${p.mp} ${local}`);
  await page.locator("#mp2").fill(`${p.mp} ${local}`);
  await page.getByRole("button", { name: "Set master password" }).click();
  await expect(page.getByText(/contains part of your email or the organization name/)).toBeVisible();
  await shot(page, "setup-mp-personal");
  await expect(page.locator("#mpm").getByText("Too guessable", { exact: true })).toBeVisible();
  await page.locator("#mp1").fill(p.mp);
  await page.locator("#mp2").fill(p.mp);
  await shot(page, "setup-2-master-password");
  await page.getByRole("button", { name: "Set master password" }).click();

  await expect(page.getByRole("heading", { name: "Register your passkey" })).toBeVisible({ timeout: 30_000 });
  await page.getByRole("button", { name: "Register passkey" }).click();
  await usePasskey(page);

  await expect(page.getByRole("heading", { name: "Register a backup passkey" })).toBeVisible();
  // The backup is a different authenticator (a security key).
  await p.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: p.auth });
  p.auth = await authenticator(p.cdp, "usb");
  await page.getByRole("button", { name: "Register backup passkey" }).click();
  await usePasskey(page);

  await expect(page.getByRole("heading", { name: "Your vault is ready" })).toBeVisible();
  await page.getByRole("button", { name: "Copy recovery info" }).click();
  const clip = await page.evaluate(() => (window as unknown as { __copied: string }).__copied);
  expect(clip).toMatch(/code [0-9A-Z]{5}(-[0-9A-Z]{1,5}){5}$/);
  await page.getByRole("button", { name: "Go to my vault" }).click();
}

// The two tests share one organization: the second continues where the first stops.
test.describe.configure({ mode: "serial" });
let eric: Person, diane: Person, claudine: Person;

test("founding owners, vault, generator, sharing, revocation, lock", async ({ browser }) => {
  const { tokens } = await (await fetch(`${CTL}/bootstrap`, { method: "POST", body: JSON.stringify({ Owners: ["eric.habimana@example.org", "diane.ingabire@example.org"] }) })).json();
  eric = await person(browser, "eric.habimana@example.org");
  diane = await person(browser, "diane.ingabire@example.org");

  // ---- setup and organization record ----
  await setup(eric, tokens[0]);
  await expect(eric.page.getByRole("heading", { name: /Finish setting up/ })).toBeVisible();
  await expect(eric.page.getByText("Waiting for the other founding Owner")).toBeVisible();
  await setup(diane, tokens[1]);
  await expect(diane.page.getByRole("heading", { name: /Finish setting up/ })).toBeVisible();
  await shot(diane.page, "setup-3-organization");
  await diane.page.locator("#genok").check();
  await diane.page.getByRole("button", { name: "Sign organization record" }).click();
  await expect(diane.page.getByText("You signed. Waiting for the other Owner")).toBeVisible();
  await eric.page.getByRole("button", { name: "Retry" }).click();
  await eric.page.locator("#genok").check();
  await eric.page.getByRole("button", { name: "Sign organization record" }).click();
  await expect(eric.page).toHaveURL(/\/vault$/);
  await expect(eric.page.getByRole("heading", { name: "Your vault is empty" })).toBeVisible();
  await shot(eric.page, "vault-empty");
  await diane.page.getByRole("button", { name: "Retry" }).click();
  await expect(diane.page).toHaveURL(/\/vault$/);

  // ---- add a password with the generator ----
  const ep = eric.page;
  await ep.getByRole("link", { name: "Add password" }).first().click();
  await ep.locator("#ef-t").fill("AWS root account");
  await ep.locator("#ef-u").fill("ops-root@example.org");
  await ep.getByRole("button", { name: "Generate" }).click();
  await expect(ep.getByRole("dialog", { name: "Password generator" })).toBeVisible();
  await shot(ep, "entry-form-generator");
  await ep.getByRole("button", { name: "Use this password" }).click();
  const pw = await ep.locator("#ef-p").inputValue();
  expect(pw).toHaveLength(20);
  await ep.locator("#ef-w").fill("https://signin.aws.amazon.com");
  await ep.locator("#ef-n").fill("Break-glass only.");
  await ep.getByRole("button", { name: "Save password" }).click();
  await expect(ep.getByRole("heading", { name: "AWS root account" })).toBeVisible();
  await expect(ep.getByText("Password saved.")).toBeVisible();

  // ---- reveal needs a passkey ----
  await ep.getByRole("button", { name: "Reveal password" }).click();
  await usePasskey(ep);
  await expect(ep.locator(".pwbig")).toHaveText(pw);
  await expect(ep.getByText("Break-glass only.")).toBeVisible();
  await shot(ep, "entry-detail-revealed");
  await ep.getByRole("button", { name: "Copy password" }).click(); // within 5 minutes: no second prompt
  await expect(ep.getByText(/Password copied. Clipboard clears in/)).toBeVisible();
  expect(await ep.evaluate(() => (window as unknown as { __copied: string }).__copied)).toBe(pw);

  // ---- vault list, search ----
  await ep.getByRole("link", { name: "All passwords" }).first().click();
  await expect(ep.getByRole("link", { name: "AWS root account" })).toBeVisible();
  await ep.locator("#vq").fill("nothing like this");
  await expect(ep.getByText("No passwords match")).toBeVisible();
  await ep.getByRole("button", { name: "Clear search and filter" }).click();
  await shot(ep, "vault-list");

  // ---- generator page ----
  await ep.getByRole("link", { name: "Generator" }).click();
  await expect(ep.getByText(/bits · Very strong/)).toBeVisible();
  await ep.getByRole("tab", { name: "Passphrase" }).click();
  await expect(ep.getByText("65 bits · Fair")).toBeVisible();
  await shot(ep, "generator");

  // ---- folders: create and share with verified fingerprint ----
  await ep.getByRole("link", { name: "Folders" }).first().click();
  await ep.getByRole("button", { name: "Create folder" }).first().click();
  await ep.locator("#nfn").fill("Finance");
  await ep.locator("#modal").getByRole("button", { name: "Create folder" }).click();
  await expect(ep.getByRole("heading", { name: "Finance" })).toBeVisible();
  await ep.getByRole("link", { name: "Share folder" }).click();
  await ep.locator("#shp").selectOption({ label: "Diane Ingabire · diane.ingabire@example.org" });
  // Diane's fingerprint on Eric's screen must equal what Diane sees on her Security page.
  const fpEric = await ep.locator(".fpgrid").innerText();
  await diane.page.getByRole("link", { name: "Security" }).click();
  await expect(diane.page.getByRole("heading", { name: "Your key fingerprint" })).toBeVisible();
  expect((await diane.page.locator(".fpgrid").innerText()).replace(/\s+/g, " ")).toBe(fpEric.replace(/\s+/g, " "));
  await ep.getByLabel("Editor").check();
  await ep.locator("#shv").check();
  await shot(ep, "share");
  await ep.getByRole("button", { name: "Share folder" }).click();
  await expect(ep.getByText(/Folder shared. Diane Ingabire is a Editor./)).toBeVisible();

  // Eric adds a password to Finance; Diane reads it.
  await ep.getByRole("link", { name: "All passwords" }).first().click();
  await ep.getByRole("link", { name: "Add password" }).first().click();
  await ep.locator("#ef-t").fill("BK Internet Banking");
  await ep.locator("#ef-folder").selectOption({ label: "Finance · 2 people" });
  await ep.locator("#ef-p").fill("Rk7$mW2!xQ9#vL4@");
  await ep.getByRole("button", { name: "Save password" }).click();
  await expect(ep.getByRole("heading", { name: "BK Internet Banking" })).toBeVisible();

  const dp = diane.page;
  await dp.reload();
  await dp.locator("#ulp").fill(diane.mp);
  await dp.getByRole("button", { name: "Unlock vault" }).click();
  await dp.getByRole("link", { name: "Shared with me" }).click();
  await expect(dp.getByRole("main").getByText("Finance", { exact: true })).toBeVisible();
  await dp.getByRole("link", { name: "Open", exact: true }).click();
  await dp.getByRole("link", { name: "BK Internet Banking" }).click();
  await dp.getByRole("button", { name: "Reveal password" }).click();
  await usePasskey(dp);
  await expect(dp.locator(".pwbig")).toHaveText("Rk7$mW2!xQ9#vL4@");

  // ---- Eric removes Diane: key rotation ----
  await ep.getByRole("link", { name: "Folders" }).first().click();
  await ep.getByRole("main").getByRole("link", { name: "Finance" }).click();
  await ep.getByRole("button", { name: "Remove access" }).click();
  await ep.locator("#ctin").fill("Diane Ingabire");
  await ep.getByRole("button", { name: "Remove access" }).last().click();
  await ep.getByRole("button", { name: "Use passkey" }).click(); // the progress dialog follows
  await expect(ep.getByRole("heading", { name: "Finished" })).toBeVisible({ timeout: 30_000 });
  await shot(ep, "rotation-done");
  await ep.getByRole("button", { name: "Done" }).click();
  await expect(ep.getByText("key version 2")).toBeVisible();

  await dp.reload();
  await dp.locator("#ulp").fill(diane.mp);
  await dp.getByRole("button", { name: "Unlock vault" }).click();
  await expect(dp.locator("#ulp")).toHaveCount(0);
  await dp.getByRole("link", { name: "All passwords" }).first().click();
  await expect(dp.getByRole("heading", { name: "Your vault is empty" })).toBeVisible();

  // ---- security, activity, lock and unlock ----
  await ep.getByRole("link", { name: "Security" }).click();
  await expect(ep.getByText("You have 2.")).toBeVisible();
  await shot(ep, "security");
  await ep.getByRole("link", { name: "My activity" }).click();
  await expect(ep.getByText("Revealed password")).toBeVisible();
  await expect(ep.getByText("Copied password")).toBeVisible();
  await shot(ep, "activity");
  await ep.getByRole("button", { name: "Lock now" }).click();
  await expect(ep.getByRole("heading", { name: "Unlock your vault" })).toBeVisible();
  await ep.locator("#ulp").fill("not my password");
  await ep.getByRole("button", { name: "Unlock vault" }).click();
  await expect(ep.getByText(/That master password is wrong. 4 attempts left/)).toBeVisible();
  await shot(ep, "unlock-error");
  await ep.locator("#ulp").fill(eric.mp);
  await ep.getByRole("button", { name: "Unlock vault" }).click();
  await expect(ep.locator("#ulp")).toHaveCount(0);
  await ep.getByRole("link", { name: "All passwords" }).first().click();
  await expect(ep.getByRole("link", { name: "AWS root account" })).toBeVisible();

  // ---- sign out and back in with the backup passkey ----
  await ep.getByRole("button", { name: "Sign out" }).click();
  await expect(ep.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await shot(ep, "signin");
  await ep.getByRole("button", { name: "Sign in with passkey" }).click();
  await usePasskey(ep);
  await expect(ep.getByRole("heading", { name: "Unlock your vault" })).toBeVisible();
  await ep.locator("#ulp").fill(eric.mp);
  await ep.getByRole("button", { name: "Unlock vault" }).click();
  await expect(ep.getByRole("link", { name: "AWS root account" })).toBeVisible();
});

/** Signs in on the management origin (its own session) and unlocks there. */
async function openManagement(p: Person) {
  const page = p.page;
  await page.getByRole("banner").getByRole("link", { name: "Open admin console" }).click();
  await expect(page).toHaveURL(/localhost:8792\/(signin|admin|unlock)/);
  if (await page.getByRole("button", { name: "Sign in with passkey" }).isVisible().catch(() => false)) {
    await page.getByRole("button", { name: "Sign in with passkey" }).click();
    await usePasskey(page);
  }
  await page.locator("#ulp").fill(p.mp);
  await page.getByRole("button", { name: "Unlock vault" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

test("management: invite, four-eyes approvals, policy, audit, lockdown", async ({ browser }) => {
  const ep = eric.page, dp = diane.page;
  await openManagement(eric);
  await expect(ep.getByText("MANAGEMENT", { exact: true })).toBeVisible();
  await expect(ep.getByText("Management tools only. Secrets cannot be viewed here.")).toBeVisible();
  await shot(ep, "mgmt-dashboard");

  // ---- invite a member through the real dialog ----
  await ep.getByRole("navigation").getByRole("link", { name: "Users", exact: true }).click();
  await expect(ep.getByRole("link", { name: "Diane Ingabire" })).toBeVisible();
  await shot(ep, "mgmt-users");
  await ep.getByRole("button", { name: "Invite user" }).click();
  await ep.locator("#ive").fill("someone@elsewhere.com");
  await ep.getByRole("button", { name: "Create invite link" }).click();
  await expect(ep.getByText("Enter a work email ending in @example.org.")).toBeVisible();
  await ep.locator("#ive").fill("claudine.mukamana@example.org");
  await ep.getByRole("button", { name: "Create invite link" }).click();
  await expect(ep.getByRole("heading", { name: "Invite link ready" })).toBeVisible();
  await shot(ep, "mgmt-invite-link");
  const link = (await ep.locator(".linkpad").innerText()).trim();
  expect(link).toMatch(/^http:\/\/localhost:8791\/i#[A-Z2-7]{32}\.[A-Z2-7]+\.[A-Z2-7]+$/);
  await ep.getByRole("button", { name: "Done" }).click();

  claudine = await person(browser, "claudine.mukamana@example.org");
  const u = new URL(link);
  await setup(claudine, u.hash.slice(1));
  await expect(claudine.page.getByRole("heading", { name: "Your vault is empty" })).toBeVisible();

  // ---- a member sees no admin side (D47) ----
  const cpm = claudine.page;
  await expect(cpm.getByRole("banner")).toBeVisible();
  await expect(cpm.getByRole("banner").getByText(/Management|admin console/i)).toHaveCount(0);
  await cpm.getByRole("navigation").getByRole("link", { name: "Security", exact: true }).click();
  await expect(cpm.getByRole("heading", { name: "Security", exact: true })).toBeVisible();
  await expect(cpm.getByRole("heading", { name: "Admin console" })).toHaveCount(0);
  await shot(cpm, "member-no-admin");
  // Signing in at the console address is refused by the server (TestMembersKeptOutOfAdminConsole).
  await cpm.getByRole("navigation").getByRole("link", { name: "All passwords" }).click();

  // Opening Users makes Eric's device check Claudine's invite MAC and sign her keys.
  await ep.getByRole("navigation").getByRole("link", { name: "Invites", exact: true }).click();
  await expect(ep.getByRole("row", { name: /claudine\.mukamana@example\.org.*Used/ })).toBeVisible();
  await ep.getByRole("navigation").getByRole("link", { name: "Users", exact: true }).click();
  await ep.getByRole("link", { name: "Claudine Mukamana" }).click();
  await expect(ep.getByRole("heading", { name: "Claudine Mukamana" })).toBeVisible();
  await shot(ep, "mgmt-user-detail");

  // ---- four eyes: Eric asks, Eric can't approve, Diane approves ----
  await ep.locator("#prole").selectOption("admin");
  await ep.getByRole("button", { name: "Change role" }).click();
  await ep.locator("#rsw").fill("Covers IT on-call in January.");
  await ep.getByRole("button", { name: "Send for approval" }).click();
  await usePasskey(ep);
  await expect(ep.getByText("Promotion sent for approval.")).toBeVisible();
  await ep.getByRole("navigation").getByRole("link", { name: /^Approvals/ }).click();
  await expect(ep.getByText("You can't approve your own request.")).toBeVisible();
  await shot(ep, "mgmt-approvals-own");

  await ep.getByRole("navigation").getByRole("link", { name: "Organization policy", exact: true }).click();
  await ep.getByRole("button", { name: "Request change" }).nth(2).click(); // idle lifetime
  await ep.locator("#plv").selectOption({ label: "10 minutes" });
  await ep.locator("#plw").fill("Shared screens at reception.");
  await ep.getByRole("button", { name: "Send for approval" }).click();
  await usePasskey(ep);
  await expect(ep.getByText("Change requested, waiting for another Owner")).toBeVisible();
  await shot(ep, "mgmt-policy");

  await openManagement(diane);
  await dp.getByRole("navigation").getByRole("link", { name: /^Approvals/ }).click();
  await expect(dp.getByText("Appoint Claudine Mukamana as Admin")).toBeVisible();
  await shot(dp, "mgmt-approvals");
  for (const title of ["Appoint Claudine Mukamana as Admin", "Idle lifetime → 10 minutes"]) {
    await dp.locator("article", { hasText: title }).getByRole("button", { name: "Approve" }).click();
    await usePasskey(dp);
    await expect(dp.getByText("Approved. The action has run.").first()).toBeVisible();
  }
  await dp.getByRole("navigation").getByRole("link", { name: "Organization policy", exact: true }).click();
  await expect(dp.getByText("10 minutes", { exact: true })).toBeVisible();
  await dp.getByRole("navigation").getByRole("link", { name: "Admins and roles", exact: true }).click();
  await expect(dp.getByRole("row", { name: /Claudine Mukamana Admin/ })).toBeVisible();
  await shot(dp, "mgmt-admins");

  // ---- audit chain, devices, folders, health, danger zone ----
  await ep.getByRole("navigation").getByRole("link", { name: "Audit log", exact: true }).click();
  await ep.getByRole("button", { name: "Verify now" }).click();
  await expect(ep.getByText(/Hash chain verified/).first()).toBeVisible();
  await ep.getByRole("button", { name: /Details for event/ }).first().click();
  await expect(ep.getByText("Previous hash")).toBeVisible();
  await shot(ep, "mgmt-audit");
  await ep.getByRole("navigation").getByRole("link", { name: "Folders", exact: true }).click();
  await expect(ep.getByText("Contents are hidden by design")).toBeVisible();
  await shot(ep, "mgmt-folders");
  await ep.getByRole("navigation").getByRole("link", { name: "Devices", exact: true }).click();
  await expect(ep.getByRole("heading", { name: "No devices enrolled" })).toBeVisible();
  await ep.getByRole("navigation").getByRole("link", { name: "Backups and health", exact: true }).click();
  await expect(ep.getByText("SQLite (WAL)")).toBeVisible();
  await ep.getByRole("button", { name: "Back up now" }).click();
  await expect(ep.getByText(/Backup done: steelpass-.*\.db\.age/)).toBeVisible();
  await expect(ep.getByText("Manual backup")).toBeVisible();
  await shot(ep, "mgmt-health");
  // Restore needs four eyes: Eric asks, Diane approves and gets the one-time token.
  await ep.getByRole("button", { name: "Restore…" }).click();
  await ep.locator("#rrw").fill("Bad bulk edit this morning.");
  await ep.getByRole("button", { name: "Send for approval" }).click();
  await usePasskey(ep);
  await dp.getByRole("navigation").getByRole("link", { name: /^Approvals/ }).click();
  await dp.locator("article", { hasText: "Restore backup" }).getByRole("button", { name: "Approve" }).click();
  await dp.getByRole("button", { name: "Use passkey" }).click(); // the token dialog follows
  await expect(dp.getByRole("heading", { name: "Restore approved" })).toBeVisible();
  await expect(dp.locator("pre")).toContainText(/-token [A-Z2-7]{32}/);
  await shot(dp, "mgmt-restore-token");
  await dp.getByRole("button", { name: "Done" }).click();

  // ---- lockdown: members are out until an Owner lifts it ----
  await ep.getByRole("navigation").getByRole("link", { name: "Emergency lockdown", exact: true }).click();
  await ep.locator("#lkp").fill("LOCK STEELPASS");
  await shot(ep, "mgmt-lockdown");
  await ep.getByRole("button", { name: "Start lockdown" }).click();
  await usePasskey(ep);
  await expect(ep.getByRole("heading", { name: "Lockdown is on" })).toBeVisible();
  await expect(ep.getByText("Emergency lockdown is on")).toBeVisible();
  await shot(ep, "mgmt-lockdown-on");

  const cp = claudine.page;
  await cp.getByRole("navigation").getByRole("link", { name: "Generator", exact: true }).click();
  await cp.reload();
  await expect(cp.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await cp.getByRole("button", { name: "Sign in with passkey" }).click();
  await cp.getByRole("button", { name: "Use passkey" }).click();
  await expect(cp.getByText("SteelPass is in emergency lockdown.")).toBeVisible();

  await ep.locator("#lc0").check();
  await ep.locator("#lc1").check();
  await ep.locator("#lfp").fill("LIFT LOCKDOWN");
  await ep.getByRole("button", { name: "Lift lockdown" }).click();
  await usePasskey(ep);
  await expect(ep.getByRole("heading", { name: "Emergency lockdown" })).toBeVisible();

  await ep.getByRole("navigation").getByRole("link", { name: "Danger zone", exact: true }).click();
  await shot(ep, "mgmt-danger");

  // ---- phone width and dark mode (design: sidebar becomes a strip, tables stack) ----
  await ep.getByRole("navigation").getByRole("link", { name: "Users", exact: true }).click();
  await ep.setViewportSize({ width: 375, height: 812 });
  await shot(ep, "mobile-users");
  await ep.getByRole("button", { name: "Switch to dark mode" }).click();
  await shot(ep, "mobile-users-dark");
  const cp2 = claudine.page;
  await cp2.setViewportSize({ width: 375, height: 812 });
  await cp2.goto("http://localhost:8791/signin");
  await shot(cp2, "mobile-signin");
});

/** Opens a person's public-origin page at path, signing in and unlocking as needed. */
async function openVaultPage(p: Person, path: string) {
  const page = p.page;
  await page.goto(`http://localhost:8791${path}`);
  await page.waitForLoadState("networkidle");
  if (await page.getByRole("button", { name: "Sign in with passkey" }).isVisible().catch(() => false)) {
    await page.getByRole("button", { name: "Sign in with passkey" }).click();
    await usePasskey(page);
    await page.locator("#ulp").waitFor();
  }
  if (await page.locator("#ulp").isVisible().catch(() => false)) {
    await page.locator("#ulp").fill(p.mp);
    await page.getByRole("button", { name: "Unlock vault" }).click();
    await page.waitForURL(`**${path}`);
  }
}

test("recovery setup, custodian pickup, drill, ownership transfer, recovery use", async ({ browser }) => {
  const ep = eric.page, dp = diane.page;
  await ep.setViewportSize({ width: 1280, height: 720 });
  await claudine.page.setViewportSize({ width: 1280, height: 720 });
  const nav = (p: Person, name: string | RegExp) => p.page.getByRole("navigation").getByRole("link", typeof name === "string" ? { name, exact: true } : { name });

  // Lockdown in the previous test ended Diane's management session: she sees that, then signs in again.
  await nav(diane, "Dashboard").click();
  await expect(dp.getByRole("heading", { name: "Your session expired" })).toBeVisible();
  await dp.goto("http://localhost:8792/signin");
  await dp.getByRole("button", { name: "Sign in with passkey" }).click();
  await usePasskey(dp);
  await dp.locator("#ulp").fill(diane.mp);
  await dp.getByRole("button", { name: "Unlock vault" }).click();
  await expect(dp.getByRole("heading", { name: "Dashboard" })).toBeVisible();

  // ---- setup ceremony: Eric proposes, Diane checks the proposal and approves ----
  await nav(eric, "Recovery").click();
  for (const n of ["Eric Habimana", "Diane Ingabire", "Claudine Mukamana"]) await ep.getByLabel(n).check();
  await shot(ep, "recovery-ceremony");
  await ep.getByRole("button", { name: /Start setup ceremony \(3\/3\)/ }).click();
  await usePasskey(ep);
  await expect(ep.getByText("Waiting for another Owner to approve.")).toBeVisible();
  await nav(diane, /^Approvals/).click();
  await dp.locator("article", { hasText: "Set up split recovery" }).getByRole("button", { name: "Approve" }).click();
  await usePasskey(dp);
  await expect(dp.getByText("Approved. The action has run.").first()).toBeVisible();

  // ---- each custodian picks up their share on their own device ----
  const words: Record<string, string> = {};
  for (const p of [eric, diane, claudine]) {
    await openVaultPage(p, "/security");
    await expect(p.page.getByRole("heading", { name: "You are a recovery custodian" })).toBeVisible();
    await p.page.getByRole("button", { name: "Show my share" }).click();
    words[p.email] = (await p.page.locator(".sharewords").innerText()).trim();
    expect(words[p.email]!.split(/\s+/)).toHaveLength(22);
    const fp = (await p.page.locator("label[for=shfp] .mono").innerText()).trim();
    await p.page.locator("#shfp").fill("0000 0000 0000 0000");
    await p.page.getByRole("button", { name: "I wrote it down" }).click();
    await expect(p.page.getByText("That doesn't match.")).toBeVisible();
    await p.page.locator("#shfp").fill(fp.toLowerCase());
    if (p === claudine) await shot(p.page, "recovery-custodian");
    await p.page.getByRole("button", { name: "I wrote it down" }).click();
    await expect(p.page.getByText(/Share confirmed/)).toBeVisible();
  }

  // ---- drill: two shares rebuild the key; the server checks a signature ----
  await openManagement(eric);
  await nav(eric, "Recovery").click();
  await expect(ep.getByText("3 of 3")).toBeVisible();
  await ep.locator("#dsh1").fill(words[eric.email]!);
  await ep.locator("#dsh2").fill(words[claudine.email]!);
  await ep.getByRole("button", { name: "Run recovery drill" }).click();
  await expect(ep.getByText("Recovery drill passed.")).toBeVisible();
  await shot(ep, "recovery-drilled");

  // ---- transfer: Eric hands his seat to Claudine (Admin) ----
  await nav(eric, "Transfer ownership").click();
  await ep.getByLabel(/Claudine Mukamana/).check();
  await ep.getByRole("button", { name: "Continue" }).click();
  await ep.getByRole("button", { name: "I understand" }).click();
  await ep.locator("#trp").fill("transfer ownership to Claudine Mukamana");
  await ep.getByRole("button", { name: "Transfer ownership" }).last().click();
  await usePasskey(ep);
  await expect(ep.getByRole("heading", { name: "Waiting for another Owner to approve" })).toBeVisible();
  await openManagement(diane);
  await nav(diane, /^Approvals/).click();
  await dp.locator("article", { hasText: "Transfer ownership from Eric Habimana to Claudine Mukamana" }).getByRole("button", { name: "Approve" }).click();
  await usePasskey(dp);
  await openManagement(claudine);
  await expect(claudine.page.getByRole("heading", { name: "Ownership offered to you" })).toBeVisible();
  await shot(claudine.page, "transfer-offer");
  await claudine.page.getByRole("button", { name: "Accept ownership" }).click();
  await usePasskey(claudine.page);
  await expect(claudine.page.getByText("You are now an Owner.")).toBeVisible();
  await nav(claudine, "Users").click();
  await expect(claudine.page.getByRole("row", { name: /Eric Habimana.*Admin/ })).toBeVisible();
  await expect(claudine.page.getByRole("row", { name: /Claudine Mukamana.*Owner/ })).toBeVisible();

  // ---- recovery use: no sign-in, notice, two shares, a new Owner ----
  const rescuerCtx = await browser.newContext();
  const rp = await rescuerCtx.newPage();
  await rp.goto("http://localhost:8792/recover");
  await expect(rp.getByRole("heading", { name: "Recover Owner access" })).toBeVisible();
  await rp.getByRole("button", { name: "Start recovery" }).click();
  await expect(rp.getByText(/Anyone can cancel in the next/)).toBeVisible();
  await shot(rp, "recover-notice");
  await fetch(`${CTL}/advance`, { method: "POST", body: JSON.stringify({ Seconds: 16 * 60 }) });
  await expect(rp.locator("#rs1")).toBeVisible({ timeout: 15_000 });
  await rp.locator("#rs1").fill(words[diane.email]!);
  await rp.locator("#rs2").fill(words[eric.email]!.split(" ").slice(0, 21).join(" ") + " zoom"); // a typo
  await rp.getByRole("button", { name: "Check both shares" }).click();
  await expect(rp.getByText(/mistyped|don't form a share/)).toBeVisible();
  await rp.locator("#rs2").fill(words[eric.email]!);
  await rp.getByRole("button", { name: "Check both shares" }).click();
  await expect(rp.getByText("Shares match the organization's recovery key.")).toBeVisible();
  await rp.locator("#rve").fill("rose.uwase@example.org");
  await rp.locator("#rvp").fill("recover Test Org");
  await rp.getByRole("button", { name: "Create the new Owner's invite" }).click();
  const link = (await rp.locator(".linkpad").innerText()).trim();
  expect(link).toMatch(/^http:\/\/localhost:8791\/i#[A-Z2-7]{32}\.[A-Z2-7]+\.[A-Z2-7]+$/);
  await shot(rp, "recover-invite");

  const rose = await person(browser, "rose.uwase@example.org");
  await setup(rose, new URL(link).hash.slice(1));
  await expect(rp.getByText("Recovery finished.")).toBeVisible({ timeout: 20_000 });
  await shot(rp, "recover-done");
  const me = await rose.page.evaluate(async () => (await fetch("/api/me")).json());
  expect(me.user.role).toBe("owner");
  // Rose's own device verifies the whole chain, including the recovery step, when it loads.
  await expect(rose.page.getByRole("heading", { name: "Your vault is empty" })).toBeVisible();
});
