// Entry point: load libsodium, find out who is signed in, start the app.
import { ApiError, get } from "./api";
import { S, start } from "./app";
import { initSodium } from "./crypto/sodium";
import { vault } from "./vault";
import "./screens/auth";
import "./screens/entries";
import "./screens/generator";
import "./screens/folders";
import "./screens/security";
import "./screens/admin";
import "./screens/owner";
import "./screens/recovery";

await initSodium();
// "/" goes to this origin's home page once we know which origin this is.
const atRoot = location.pathname === "/";
try {
  await vault.refreshMe();
} catch (e) {
  if (e instanceof ApiError && e.code === "device_not_enrolled") {
    S.screen.deviceId = e.extra.deviceId;
    history.replaceState(null, "", "/state/device");
  }
  // 401: not signed in; the router sends people to /signin.
  const info = await get<{ org: string; listener: string }>("/api/info").catch(() => ({ org: "", listener: "public" }));
  vault.orgName = info.org;
  vault.listenerHint = info.listener;
}
if (atRoot) history.replaceState(null, "", (vault.me?.listener ?? vault.listenerHint) === "mgmt" ? "/admin" : "/vault");
start();
