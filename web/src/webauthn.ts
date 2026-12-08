// WebAuthn glue: turns the server's options (go-webauthn JSON, base64url
// fields) into browser calls and the browser's answers back into JSON.
// User verification is always required by the server.

const fromB64url = (s: string): ArrayBuffer => {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "="));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out.buffer;
};

const toB64url = (b: ArrayBuffer | null): string | null => {
  if (b === null) return null;
  let s = "";
  for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const creds = (list: Json[] | undefined) => (list ?? []).map((c) => ({ ...c, id: fromB64url(c.id) }));

export async function createPasskey(options: Json): Promise<Json> {
  const pk = options.publicKey as Json;
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...pk,
      challenge: fromB64url(pk.challenge),
      user: { ...pk.user, id: fromB64url(pk.user.id) },
      excludeCredentials: creds(pk.excludeCredentials),
    } as PublicKeyCredentialCreationOptions,
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("cancelled");
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: toB64url(r.clientDataJSON),
      attestationObject: toB64url(r.attestationObject),
      transports: typeof r.getTransports === "function" ? r.getTransports() : [],
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}

export async function usePasskey(options: Json): Promise<Json> {
  const pk = options.publicKey as Json;
  const cred = (await navigator.credentials.get({
    publicKey: { ...pk, challenge: fromB64url(pk.challenge), allowCredentials: creds(pk.allowCredentials) } as PublicKeyCredentialRequestOptions,
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("cancelled");
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: toB64url(r.clientDataJSON),
      authenticatorData: toB64url(r.authenticatorData),
      signature: toB64url(r.signature),
      userHandle: toB64url(r.userHandle),
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}

/** The kind label stored with a passkey, from the authenticator's transports. */
export function passkeyKind(credential: Json): "platform" | "security-key" | "phone" {
  const t: string[] = credential.response?.transports ?? [];
  if (t.includes("internal")) return "platform";
  if (t.includes("hybrid")) return "phone";
  return "security-key";
}
