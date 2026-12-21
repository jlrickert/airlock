// Passkeys: sign-in, re-authentication and registration with WebAuthn, and
// keeping the browser's password manager in step with the passkeys this
// gateway still accepts. Each button is sent hidden and shown only where the
// browser can use it. The server checks everything; this only asks the
// browser and passes the answer on.

import { csrf, ready } from "./ui.js";

// --- base64url, and the JSON helpers' fallbacks -----------------------------
// parseCreationOptionsFromJSON, parseRequestOptionsFromJSON and toJSON are
// newly Baseline; where one is missing the same conversion is done here.

function decode(text) {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
}

function encode(buffer) {
  let bin = "";
  for (const b of new Uint8Array(buffer)) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const withIDs = (list) => (list ?? []).map((c) => ({ ...c, id: decode(c.id) }));

function creationOptions(json) {
  if (PublicKeyCredential.parseCreationOptionsFromJSON) {
    return PublicKeyCredential.parseCreationOptionsFromJSON(json);
  }
  return {
    ...json,
    challenge: decode(json.challenge),
    user: { ...json.user, id: decode(json.user.id) },
    excludeCredentials: withIDs(json.excludeCredentials),
  };
}

function requestOptions(json) {
  if (PublicKeyCredential.parseRequestOptionsFromJSON) {
    return PublicKeyCredential.parseRequestOptionsFromJSON(json);
  }
  return { ...json, challenge: decode(json.challenge), allowCredentials: withIDs(json.allowCredentials) };
}

function credentialJSON(credential) {
  if (typeof credential.toJSON === "function") {
    try {
      return credential.toJSON();
    } catch {
      // Some password-manager extensions wrap the credential badly; the
      // fields are read directly below instead.
    }
  }
  const r = credential.response;
  const response = { clientDataJSON: encode(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = encode(r.attestationObject);
    response.transports = r.getTransports?.() ?? [];
  } else {
    response.authenticatorData = encode(r.authenticatorData);
    response.signature = encode(r.signature);
    if (r.userHandle) {
      response.userHandle = encode(r.userHandle);
    }
  }
  return {
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
    response,
  };
}

async function capabilities() {
  if (!window.PublicKeyCredential) {
    return null;
  }
  if (PublicKeyCredential.getClientCapabilities) {
    try {
      return await PublicKeyCredential.getClientCapabilities();
    } catch {
      // Fall through to the older checks.
    }
  }
  const [conditionalGet, passkeyPlatformAuthenticator] = await Promise.all([
    PublicKeyCredential.isConditionalMediationAvailable?.() ?? false,
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(),
  ]);
  return { conditionalGet, passkeyPlatformAuthenticator };
}

// --- talking to the gateway -------------------------------------------------

class Reauth extends Error {}

async function post(url, body) {
  const headers = { Accept: "application/json" };
  const token = csrf();
  if (token) {
    headers["X-CSRF-Token"] = token;
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(url, {
    method: "POST",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.redirected) {
    // The session ended; the gateway sent the sign-in page instead.
    location.assign(res.url);
    throw new Reauth();
  }
  let data = {};
  try {
    data = await res.json();
  } catch {
    // An answer without JSON keeps the general message.
  }
  if (res.status === 403 && data.reauth) {
    location.assign(data.reauth);
    throw new Reauth();
  }
  return { ok: res.ok, status: res.status, data };
}

function say(message) {
  const status = document.querySelector("[data-passkey-status]");
  if (status) {
    status.textContent = message;
  }
}

const tryAgain = "Something went wrong. Try again.";

// forget tells the password manager that the gateway does not know a
// passkey, so it stops offering it. The RP ID comes from the gateway.
async function forget(rpId, credentialId) {
  if (!PublicKeyCredential.signalUnknownCredential) {
    return;
  }
  try {
    await PublicKeyCredential.signalUnknownCredential({ rpId, credentialId });
  } catch (err) {
    console.warn("passkey: signalUnknownCredential:", err);
  }
}

function base64url(value) {
  return typeof value === "string" && value.length > 0 && value.length % 4 !== 1 && /^[A-Za-z0-9_-]+$/.test(value);
}

// sync tells the password manager which of the owner's passkeys this
// gateway still accepts, so a removed one is no longer offered.
async function sync() {
  const el = document.querySelector("[data-passkey-sync]");
  if (!el || !window.PublicKeyCredential?.signalAllAcceptedCredentials) {
    return;
  }
  const { passkeyRpId: rpId, passkeyUserId: userId } = el.dataset;
  if (!userId) {
    return; // No passkey was ever registered.
  }
  const ids = (el.dataset.passkeyCredentialIds ?? "").split(" ").filter(Boolean);
  if (!rpId || !base64url(userId) || !ids.every(base64url)) {
    console.warn("passkey: not syncing; the page's RP ID, user ID or credential IDs are malformed");
    return;
  }
  try {
    await PublicKeyCredential.signalAllAcceptedCredentials({ rpId, userId, allAcceptedCredentialIds: ids });
  } catch (err) {
    console.warn("passkey: signalAllAcceptedCredentials:", err);
  }
}

// --- sign-in ------------------------------------------------------------------

let prompt = new AbortController();

// signIn asks for a passkey: quietly in the password field's autofill when
// conditional, or with the browser's dialog when the button is pressed.
async function signIn(conditional) {
  prompt.abort();
  prompt = new AbortController();
  const { signal } = prompt;
  const options = await post("/login/passkey/options");
  if (signal.aborted) {
    return;
  }
  if (!options.ok) {
    if (!conditional) {
      say(options.data.error ?? tryAgain);
    }
    return;
  }
  const publicKey = requestOptions(options.data);
  let credential;
  try {
    credential = await navigator.credentials.get({
      publicKey,
      signal,
      ...(conditional ? { mediation: "conditional" } : {}),
    });
  } catch (err) {
    if (err.name === "AbortError") {
      return;
    }
    if (!conditional) {
      say(err.name === "NotAllowedError" ? "No passkey was used." : "The browser could not use a passkey.");
      armAutofill();
    }
    return;
  }
  if (!credential) {
    return;
  }
  const answer = credentialJSON(credential);
  const verified = await post("/login/passkey", answer);
  if (verified.ok) {
    location.assign(verified.data.redirect ?? "/");
    return;
  }
  say(verified.data.error ?? tryAgain);
  if (verified.status === 404) {
    await forget(publicKey.rpId, answer.id);
  }
  armAutofill();
}

let autofill = false;

function armAutofill() {
  if (autofill && document.querySelector('input[autocomplete~="webauthn"]')) {
    signIn(true).catch(report);
  }
}

// --- re-authentication -----------------------------------------------------------

async function reauth(button) {
  const options = await post("/reauth/passkey/options");
  if (!options.ok) {
    say(options.data.error ?? tryAgain);
    return;
  }
  const publicKey = requestOptions(options.data);
  let credential;
  try {
    credential = await navigator.credentials.get({ publicKey });
  } catch (err) {
    say(err.name === "NotAllowedError" ? "No passkey was used." : "The browser could not use a passkey.");
    return;
  }
  const answer = credentialJSON(credential);
  const next = encodeURIComponent(button.dataset.passkeyNext || "/");
  const verified = await post(`/reauth/passkey?next=${next}`, answer);
  if (verified.ok) {
    location.assign(verified.data.redirect ?? "/");
    return;
  }
  say(verified.data.error ?? tryAgain);
  if (verified.status === 404) {
    await forget(publicKey.rpId, answer.id);
  }
}

// --- approving a CLI change ---------------------------------------------------------

async function approve(button) {
  const id = encodeURIComponent(button.dataset.passkeyId ?? "");
  const options = await post(`/approvals/${id}/options`);
  if (!options.ok) {
    say(options.data.error ?? tryAgain);
    return;
  }
  const publicKey = requestOptions(options.data);
  let credential;
  try {
    credential = await navigator.credentials.get({ publicKey });
  } catch (err) {
    say(err.name === "NotAllowedError" ? "No passkey was used; nothing was approved." : "The browser could not use a passkey.");
    return;
  }
  const answer = credentialJSON(credential);
  const verified = await post(`/approvals/${id}/approve`, answer);
  if (verified.ok) {
    location.assign(verified.data.redirect ?? "/approvals");
    return;
  }
  say(verified.data.error ?? tryAgain);
  if (verified.status === 404 && verified.data.error?.startsWith("This passkey")) {
    await forget(publicKey.rpId, answer.id);
  }
}

// --- registration -----------------------------------------------------------------

async function register() {
  const options = await post("/security/passkeys/options");
  if (!options.ok) {
    say(options.data.error ?? tryAgain);
    return;
  }
  const publicKey = creationOptions(options.data);
  let credential;
  try {
    credential = await navigator.credentials.create({ publicKey });
  } catch (err) {
    const messages = {
      InvalidStateError: "This passkey provider already holds a passkey for this gateway.",
      NotAllowedError: "No passkey was created.",
      SecurityError: "The browser refused: the gateway's base_url must match the address in the address bar.",
    };
    say(messages[err.name] ?? "The browser could not create a passkey.");
    return;
  }
  const answer = credentialJSON(credential);
  let stored = false;
  try {
    const verified = await post("/security/passkeys", answer);
    if (verified.ok) {
      stored = true;
      location.assign(verified.data.redirect ?? "/security");
      return;
    }
    say(verified.data.error ?? tryAgain);
  } finally {
    // A passkey the gateway did not keep would be offered for nothing.
    if (!stored) {
      await forget(publicKey.rp.id, answer.id);
    }
  }
}

// --- wiring ---------------------------------------------------------------------------

function report(err) {
  if (err instanceof Reauth) {
    return;
  }
  console.error("passkey:", err);
  say(tryAgain);
}

const actions = {
  passkeyLogin: () => signIn(false),
  passkeyReauth: (button) => reauth(button),
  passkeyRegister: () => register(),
  passkeyApprove: (button) => approve(button),
};

document.addEventListener("click", async ({ target }) => {
  const button =
    target instanceof Element
      ? target.closest("[data-passkey-login], [data-passkey-reauth], [data-passkey-register], [data-passkey-approve]")
      : null;
  if (!button || button.disabled) {
    return;
  }
  const action = Object.keys(actions).find((key) => key in button.dataset);
  say("");
  button.disabled = true;
  try {
    await actions[action](button);
  } catch (err) {
    report(err);
  } finally {
    button.disabled = false;
  }
});

async function setUp() {
  const caps = await capabilities();
  const show = (selector, usable) => {
    for (const el of document.querySelectorAll(selector)) {
      el.hidden = !usable;
    }
  };
  const anyPasskey = caps !== null;
  // Creating one needs a passkey provider on this device, and the
  // autofill that later offers it.
  const create = anyPasskey && caps.passkeyPlatformAuthenticator && caps.conditionalGet;
  show("[data-passkey-login], [data-passkey-reauth], [data-passkey-approve]", anyPasskey);
  show("[data-passkey-register]", create);
  const offered = document.querySelector(
    "[data-passkey-login], [data-passkey-reauth], [data-passkey-register], [data-passkey-approve]",
  );
  const usable = document.querySelector("[data-passkey-register]") ? create : anyPasskey;
  show("[data-passkey-unsupported]", Boolean(offered) && !usable);
  autofill = Boolean(caps?.conditionalGet && document.querySelector("[data-passkey-login]"));
  armAutofill();
  await sync();
}

ready(() => setUp().catch(report));
