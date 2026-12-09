// Local demo with real passkeys for you (make demo). Needs the dev server
// on 8781 (vault), 8782 (admin console), 8783 (control); scripts/demo.sh starts it.
//
// You are a founding Owner (you.owner@example.org) in your own Chrome, with
// your own passkeys (Touch ID). The other founding Owner, Diane, runs here
// in a hidden browser with a simulated passkey that approves itself. Once
// you have both signed the organization record, Diane invites a Member
// (you.member@example.org) for you to set up in a second Chrome profile.
import { chromium, expect } from "@playwright/test";

const PUB = "http://localhost:8781";
const CTL = "http://localhost:8783";
const OWNER = "you.owner@example.org";
const MEMBER = "you.member@example.org";
const DIANE = { email: "diane.ingabire@example.org", mp: "harbor lantern quiet 82 Mosaic fern" };
const FOREVER = { timeout: 0 }; // wait as long as you need

const asLink = (email, next) => `${CTL}/as?email=${encodeURIComponent(email)}&next=${encodeURIComponent(next)}`;
const say = (s = "") => console.log(s);

async function usePasskey(page) {
  await page.getByRole("button", { name: "Use passkey" }).click();
  await expect(page.getByText("Passkey verified")).toBeVisible();
  await expect(page.locator("#modal.on")).toHaveCount(0);
}

async function authenticator(cdp, transport) {
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport, hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
}

/** Polls by clicking refresh until the locator shows up (Diane waiting on you). */
async function waitFor(page, locator, refresh) {
  for (;;) {
    if (await locator.isVisible().catch(() => false)) return;
    await refresh().catch(() => {});
    await page.waitForTimeout(3000);
  }
}

const { tokens } = await (await fetch(`${CTL}/bootstrap`, { method: "POST", body: JSON.stringify({ Owners: [OWNER, DIANE.email] }) })).json();
const browser = await chromium.launch(); // hidden; Diane only
const ctx = await browser.newContext({ baseURL: PUB });
await ctx.addCookies([{ name: "dev_access", value: DIANE.email, domain: "localhost", path: "/" }]);
await ctx.grantPermissions(["clipboard-read", "clipboard-write"]);
const page = await ctx.newPage();
const cdp = await ctx.newCDPSession(page);
await cdp.send("WebAuthn.enable");
await authenticator(cdp, "internal");

say(`
SteelPass demo is running. Leave this window open; Ctrl+C stops everything.

STEP 1: you, as a founding Owner (Chrome, your usual profile)
  Open: ${asLink(OWNER, `${PUB}/i#${tokens[0]}`)}
  - Accept the invite and set a master password: 14+ characters, a few words is easiest.
    It may not contain "owner", "example" or "test" (your email, the org name);
    the page says why if it refuses one.
  - Register passkey: choose iCloud Keychain / this Mac and use Touch ID.
  - Register backup passkey: it must be a different one. Pick the other option Chrome
    offers (Chrome profile / Google Password Manager), a security key, or your phone.
  - Copy the recovery info, then Go to my vault.
`);

// Diane sets up now; she can't sign until you've finished yours.
await page.goto(`/i#${tokens[1]}`);
await page.getByRole("button", { name: "Accept invite" }).click();
await page.locator("#mp1").fill(DIANE.mp);
await page.locator("#mp2").fill(DIANE.mp);
await page.locator("#mpack").check();
await page.getByRole("button", { name: "Set master password" }).click();
await page.getByRole("button", { name: "Register passkey" }).click({ timeout: 60_000 });
await usePasskey(page);
await authenticator(cdp, "usb");
await page.getByRole("button", { name: "Register backup passkey" }).click();
await usePasskey(page);
await page.getByRole("button", { name: "Copy recovery info" }).click();
await page.getByRole("button", { name: "Go to my vault" }).click();
say("  (Diane has set up. Waiting for you to finish yours…)");

await waitFor(page, page.locator("#genok"), () => page.getByRole("button", { name: "Retry" }).click({ timeout: 2000 }));
await page.locator("#genok").check();
await page.getByRole("button", { name: "Sign organization record" }).click();
await expect(page.getByText("You signed. Waiting for the other Owner")).toBeVisible();
say(`
STEP 2: sign the organization record
  Your page now shows Diane's fingerprint. (In real life you compare it with her in person.)
  Tick the box and click "Sign organization record". Diane has already signed.
`);
await waitFor(page, page.getByRole("heading", { name: "All passwords", exact: true }), () => page.getByRole("button", { name: "Retry" }).click({ timeout: 2000 }));
say("  (Organization record signed by both Owners.)");

// Diane invites the Member from the admin console.
await page.getByRole("banner").getByRole("link", { name: "Open admin console" }).click();
await page.getByRole("button", { name: "Sign in with passkey" }).click();
await usePasskey(page);
await page.locator("#ulp").fill(DIANE.mp);
await page.getByRole("button", { name: "Unlock vault" }).click();
await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
await page.getByRole("navigation").getByRole("link", { name: "Users", exact: true }).click();
await page.getByRole("button", { name: "Invite user" }).click();
await page.locator("#ive").fill(MEMBER);
await page.getByRole("button", { name: "Create invite link" }).click();
const link = (await page.locator(".linkpad").innerText()).trim();
await page.getByRole("button", { name: "Done" }).click();

say(`
STEP 3: you, as a Member (a second Chrome profile, so the two logins stay apart)
  In Chrome: profile icon (top right) > Add > Continue without an account. In that new window open:
  ${asLink(MEMBER, link)}
  - Same steps as before: master password (no "member", "example" or "test"), Touch ID, then a backup passkey.
  - You'll see no admin console button: Members don't get one.
`);

// An Owner's device checks the newcomer's invite binding and signs their keys
// when it opens Users. Diane keeps doing that until the Member appears.
await waitFor(page, page.getByRole("row", { name: new RegExp(`${MEMBER.replace(/[.]/g, "\\.")}.*Used`) }), async () => {
  await page.getByRole("navigation").getByRole("link", { name: "Invites", exact: true }).click();
});
await page.getByRole("navigation").getByRole("link", { name: "Users", exact: true }).click();
say(`  (Your Member account is set up, and Diane's device has signed its keys.)

DONE. Signing in later:
  - Owner  (your usual Chrome profile):  ${PUB}/signin   admin console: http://localhost:8782/admin
  - Member (the second profile):         ${PUB}/signin
  Click "Sign in with passkey", use Touch ID, then your master password.
  Data lasts until you stop the demo (Ctrl+C); the next run starts fresh.
`);

// Keep Diane's admin console session alive so she can sign anyone new.
for (;;) {
  await page.waitForTimeout(60_000);
  await page.getByRole("navigation").getByRole("link", { name: "Users", exact: true }).click().catch(() => {});
}
