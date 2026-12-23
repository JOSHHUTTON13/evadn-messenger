// EVADN MESSENGER push relay — free Cloudflare Worker.
//
// Job: wake a phone via FCM when a contact calls/messages and the app is
// closed, and hold an encrypted offline mailbox so messages land like
// Messenger even when the recipient is offline. Wake payloads carry ONLY
// type + sender code. Mailbox payloads are ECDH+AES-256-GCM ciphertext
// made on the sender's phone — this relay never sees plaintext, location
// or media, only codes/kind/timing/size. Mail expires after 7 days and is
// deleted as soon as the recipient acks it.
//
// Secrets (wrangler secret put, never in code/APK/chat):
//   FCM_SERVICE_ACCOUNT  full Firebase service-account JSON
//   TURN_KEY_ID / TURN_KEY_API_TOKEN  optional Cloudflare Realtime TURN
//     key; when set, POST /turn-credentials mints short-lived ICE servers
//     for registered installs (signed request, checked against KV pub).
// KV binding: EVADN_PUSH (registrations, rate limits, nonce replay cache,
//   mailbox mbox:<to>:<id> ciphertext, 7-day TTL)
//
// Auth:
//   POST /register {code, token, secret, pub, ts, sig}
//     sig = ECDSA P-256 (raw r||s, base64url) over
//           "register|<code>|<token>|<secret>|<ts>" by the install's EC key.
//     A code can only be re-registered by the same key, so nobody else can
//     hijack a code's push token.
//   POST /wake {to, from, type, ts, nonce, sig}
//     sig = HMAC-SHA256 (base64url) over "wake|<to>|<from>|<type>|<ts>|<nonce>"
//           keyed with the recipient's wake secret, which they share only
//           with added contacts over the encrypted channel. So only added
//           contacts can wake each other. Rate-limited + replay-checked.

export const TYPES = ["call", "message", "story", "ptt"];
const CODE_RE = /^[A-Z2-9]{12}$/;
const MAX_SKEW_MS = 5 * 60 * 1000;
const RATE_LIMIT = 30;          // wakes per from->to per hour
const RATE_WINDOW_S = 3600;
export const MAILBOX_KINDS = ["text", "voice", "picture", "file", "missed-call", "ack"];
export const MAILBOX_MAX_PAYLOAD = 2800000; // base64 chars (~2MB file)
export const MAILBOX_TTL_S = 7 * 24 * 3600;
const MAILBOX_RATE_LIMIT = 240; // puts per from->to per hour
const MAILBOX_FETCH_MAX = 50;

export function validType(t) { return TYPES.includes(t); }
export function validCode(c) { return typeof c === "string" && CODE_RE.test(c); }

export function validateWake(body, now = Date.now()) {
  if (!body || typeof body !== "object") return "bad body";
  if (!validCode(body.to) || !validCode(body.from)) return "bad code";
  if (body.to === body.from) return "self wake";
  if (!validType(body.type)) return "bad type";
  if (typeof body.ts !== "number" || Math.abs(now - body.ts) > MAX_SKEW_MS)
    return "stale timestamp";
  if (typeof body.nonce !== "string" || body.nonce.length < 8 || body.nonce.length > 64)
    return "bad nonce";
  if (typeof body.sig !== "string" || body.sig.length < 20) return "bad sig";
  // Reject any attempt to smuggle content through the wake payload.
  for (const k of Object.keys(body)) {
    if (!["to", "from", "type", "ts", "nonce", "sig"].includes(k))
      return "unexpected field: " + k;
  }
  return null;
}

export function validateRegister(body, now = Date.now()) {
  if (!body || typeof body !== "object") return "bad body";
  if (!validCode(body.code)) return "bad code";
  if (typeof body.token !== "string" || body.token.length < 20 || body.token.length > 4096)
    return "bad token";
  if (typeof body.secret !== "string" || body.secret.length < 20 || body.secret.length > 128)
    return "bad secret";
  if (typeof body.pub !== "string" || body.pub.length < 40) return "bad pub";
  if (typeof body.ts !== "number" || Math.abs(now - body.ts) > MAX_SKEW_MS)
    return "stale timestamp";
  if (typeof body.sig !== "string" || body.sig.length < 40) return "bad sig";
  return null;
}

export function validMailboxKind(k) { return MAILBOX_KINDS.includes(k); }
const ID_RE = /^[A-Za-z0-9-]{8,64}$/;

export function validateMailboxPut(body, now = Date.now()) {
  if (!body || typeof body !== "object") return "bad body";
  if (!validCode(body.to) || !validCode(body.from)) return "bad code";
  if (body.to === body.from) return "self mail";
  if (!validMailboxKind(body.kind)) return "bad kind";
  if (typeof body.id !== "string" || !ID_RE.test(body.id)) return "bad id";
  if (typeof body.payload !== "string" || body.payload.length < 20
      || body.payload.length > MAILBOX_MAX_PAYLOAD) return "bad payload";
  if (typeof body.ts !== "number" || Math.abs(now - body.ts) > MAX_SKEW_MS)
    return "stale timestamp";
  if (typeof body.nonce !== "string" || body.nonce.length < 8 || body.nonce.length > 64)
    return "bad nonce";
  if (typeof body.sig !== "string" || body.sig.length < 20) return "bad sig";
  for (const k of Object.keys(body)) {
    if (!["to", "from", "id", "kind", "payload", "ts", "nonce", "sig"].includes(k))
      return "unexpected field: " + k;
  }
  return null;
}

export function validateMailboxFetch(body, now = Date.now()) {
  if (!body || typeof body !== "object") return "bad body";
  if (!validCode(body.code)) return "bad code";
  if (typeof body.ts !== "number" || Math.abs(now - body.ts) > MAX_SKEW_MS)
    return "stale timestamp";
  if (typeof body.nonce !== "string" || body.nonce.length < 8 || body.nonce.length > 64)
    return "bad nonce";
  if (typeof body.sig !== "string" || body.sig.length < 40) return "bad sig";
  for (const k of Object.keys(body)) {
    if (!["code", "ts", "nonce", "sig"].includes(k))
      return "unexpected field: " + k;
  }
  return null;
}

export function validateMailboxAck(body, now = Date.now()) {
  if (!body || typeof body !== "object") return "bad body";
  if (!validCode(body.code)) return "bad code";
  if (!Array.isArray(body.ids) || body.ids.length === 0 || body.ids.length > MAILBOX_FETCH_MAX
      || body.ids.some((i) => typeof i !== "string" || !ID_RE.test(i)))
    return "bad ids";
  if (typeof body.ts !== "number" || Math.abs(now - body.ts) > MAX_SKEW_MS)
    return "stale timestamp";
  if (typeof body.nonce !== "string" || body.nonce.length < 8 || body.nonce.length > 64)
    return "bad nonce";
  if (typeof body.sig !== "string" || body.sig.length < 40) return "bad sig";
  for (const k of Object.keys(body)) {
    if (!["code", "ids", "ts", "nonce", "sig"].includes(k))
      return "unexpected field: " + k;
  }
  return null;
}

export async function sha256Hex(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** FCM HTTP v1 message: data-only, high priority, wake fields only. */
export function buildFcmMessage(token, type, from) {
  return {
    message: {
      token,
      data: { type, from },
      android: {
        priority: "HIGH",
        ttl: type === "call" ? "60s" : "3600s",
        collapse_key: "evadn-" + type + "-" + from,
      },
    },
  };
}

function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const enc = new TextEncoder();

export async function hmacB64url(secretB64url, data) {
  const key = await crypto.subtle.importKey(
    "raw", b64urlToBytes(secretB64url),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return bytesToB64url(new Uint8Array(sig));
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function validateTurn(body, now = Date.now()) {
  if (!body || typeof body !== "object") return "bad body";
  if (!validCode(body.code)) return "bad code";
  if (typeof body.ts !== "number" || Math.abs(now - body.ts) > MAX_SKEW_MS)
    return "stale timestamp";
  if (typeof body.sig !== "string" || body.sig.length < 40) return "bad sig";
  for (const k of Object.keys(body)) {
    if (!["code", "ts", "sig"].includes(k)) return "unexpected field: " + k;
  }
  return null;
}

export async function verifyTurnSig(body, pubB64) {
  try {
    const pubBytes = Uint8Array.from(atob(pubB64), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "spki", pubBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const data = enc.encode(`turn|${body.code}|${body.ts}`);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, b64urlToBytes(body.sig), data);
  } catch { return false; }
}

export async function verifyOwnSig(pubB64, sigB64url, dataStr) {
  try {
    const pubBytes = Uint8Array.from(atob(pubB64), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "spki", pubBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key,
      b64urlToBytes(sigB64url), enc.encode(dataStr));
  } catch { return false; }
}

export async function verifyRegisterSig(body) {
  try {
    const pubBytes = Uint8Array.from(atob(body.pub), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "spki", pubBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const data = enc.encode(
      `register|${body.code}|${body.token}|${body.secret}|${body.ts}`);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, key, b64urlToBytes(body.sig), data);
  } catch { return false; }
}

// ---- FCM OAuth2 (service account JWT -> access token, cached) ----
let cachedToken = null; // {token, exp}
export async function fcmAccessToken(env, fetchFn = fetch) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.exp > now + 60) return cachedToken.token;
  const sa = JSON.parse(env.FCM_SERVICE_ACCOUNT);
  const header = bytesToB64url(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = bytesToB64url(enc.encode(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now, exp: now + 3600,
  })));
  const unsigned = header + "." + claims;
  const pem = sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const keyBytes = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey(
    "pkcs8", keyBytes, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false, ["sign"]);
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, enc.encode(unsigned));
  const jwt = unsigned + "." + bytesToB64url(new Uint8Array(sig));
  const res = await fetchFn("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
      + "&assertion=" + jwt,
  });
  if (!res.ok) throw new Error("oauth failed " + res.status);
  const json = await res.json();
  cachedToken = { token: json.access_token, exp: now + (json.expires_in || 3600) };
  return cachedToken.token;
}

export async function sendFcm(env, token, type, from, fetchFn = fetch) {
  const sa = JSON.parse(env.FCM_SERVICE_ACCOUNT);
  const access = await fcmAccessToken(env, fetchFn);
  const res = await fetchFn(
    `https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + access,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(buildFcmMessage(token, type, from)),
    });
  return res.status;
}

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status, headers: { "Content-Type": "application/json" },
  });
}

export async function handleRequest(request, env, fetchFn = fetch) {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/") {
    return jsonRes({ ok: true, service: "evadn-push-relay", mailbox: true });
  }
  if (request.method !== "POST") return jsonRes({ error: "method" }, 405);
  let body;
  try { body = await request.json(); }
  catch { return jsonRes({ error: "bad json" }, 400); }
  const kv = env.EVADN_PUSH;

  if (url.pathname === "/register") {
    const err = validateRegister(body);
    if (err) return jsonRes({ error: err }, 400);
    if (!(await verifyRegisterSig(body)))
      return jsonRes({ error: "bad signature" }, 403);
    const existing = await kv.get("reg:" + body.code, "json");
    if (existing && existing.pub !== body.pub)
      return jsonRes({ error: "code registered to another key" }, 403);
    await kv.put("reg:" + body.code, JSON.stringify({
      token: body.token, secret: body.secret, pub: body.pub,
      updated: Date.now(),
    }));
    return jsonRes({ ok: true });
  }

  if (url.pathname === "/wake") {
    const err = validateWake(body);
    if (err) return jsonRes({ error: err }, 400);
    const reg = await kv.get("reg:" + body.to, "json");
    if (!reg) return jsonRes({ error: "not registered" }, 404);
    const expected = await hmacB64url(reg.secret,
      `wake|${body.to}|${body.from}|${body.type}|${body.ts}|${body.nonce}`);
    if (!timingSafeEqual(expected, body.sig))
      return jsonRes({ error: "bad signature" }, 403);
    // Replay cache
    const nonceKey = "nonce:" + body.to + ":" + body.nonce;
    if (await kv.get(nonceKey)) return jsonRes({ error: "replay" }, 409);
    await kv.put(nonceKey, "1", { expirationTtl: 600 });
    // Rate limit per sender->recipient
    const rlKey = "rl:" + body.from + ":" + body.to;
    const count = parseInt((await kv.get(rlKey)) || "0", 10);
    if (count >= RATE_LIMIT) return jsonRes({ error: "rate limited" }, 429);
    await kv.put(rlKey, String(count + 1), { expirationTtl: RATE_WINDOW_S });
    if (!env.FCM_SERVICE_ACCOUNT)
      return jsonRes({ error: "relay not configured (FCM secret missing)" }, 503);
    try {
      const status = await sendFcm(env, reg.token, body.type, body.from, fetchFn);
      if (status >= 200 && status < 300) return jsonRes({ ok: true });
      return jsonRes({ error: "fcm " + status }, 502);
    } catch (e) {
      return jsonRes({ error: "fcm send failed" }, 502);
    }
  }


  if (url.pathname === "/mailbox/put") {
    const err = validateMailboxPut(body);
    if (err) return jsonRes({ error: err }, 400);
    const reg = await kv.get("reg:" + body.to, "json");
    if (!reg) return jsonRes({ error: "not registered" }, 404);
    // Contacts-only: signed with the recipient's wake secret, which they
    // share only with added contacts over the encrypted channel.
    const expected = await hmacB64url(reg.secret,
      `mailbox-put|${body.to}|${body.from}|${body.id}|${body.kind}|${body.ts}|${body.nonce}|${await sha256Hex(body.payload)}`);
    if (!timingSafeEqual(expected, body.sig))
      return jsonRes({ error: "bad signature" }, 403);
    const nonceKey = "nonce:" + body.to + ":" + body.nonce;
    if (await kv.get(nonceKey)) return jsonRes({ error: "replay" }, 409);
    await kv.put(nonceKey, "1", { expirationTtl: 600 });
    const rlKey = "mrl:" + body.from + ":" + body.to;
    const count = parseInt((await kv.get(rlKey)) || "0", 10);
    if (count >= MAILBOX_RATE_LIMIT) return jsonRes({ error: "rate limited" }, 429);
    await kv.put(rlKey, String(count + 1), { expirationTtl: RATE_WINDOW_S });
    const key = "mbox:" + body.to + ":" + body.id;
    const existing = await kv.get(key, "json");
    if (existing) {
      if (existing.from !== body.from)
        return jsonRes({ error: "id clash" }, 409);
      return jsonRes({ ok: true, duplicate: true }); // dedup by message id
    }
    await kv.put(key, JSON.stringify({
      from: body.from, kind: body.kind, ts: body.ts, payload: body.payload,
    }), { expirationTtl: MAILBOX_TTL_S });
    // Bing: wake-only FCM (type + sender code), best effort — the mail is
    // stored either way and fetched on next app open.
    let push = "skipped";
    if (env.FCM_SERVICE_ACCOUNT && body.kind !== "ack") {
      try {
        const status = await sendFcm(env, reg.token,
          body.kind === "voice" ? "ptt" : "message", body.from, fetchFn);
        push = status >= 200 && status < 300 ? "sent" : "fcm " + status;
      } catch { push = "failed"; }
    }
    return jsonRes({ ok: true, push });
  }

  if (url.pathname === "/mailbox/fetch") {
    const err = validateMailboxFetch(body);
    if (err) return jsonRes({ error: err }, 400);
    const reg = await kv.get("reg:" + body.code, "json");
    if (!reg) return jsonRes({ error: "not registered" }, 404);
    if (!(await verifyOwnSig(reg.pub, body.sig,
        `mailbox-fetch|${body.code}|${body.ts}|${body.nonce}`)))
      return jsonRes({ error: "bad signature" }, 403);
    const listed = await kv.list({ prefix: "mbox:" + body.code + ":",
                                   limit: MAILBOX_FETCH_MAX });
    const items = [];
    for (const k of listed.keys) {
      const v = await kv.get(k.name, "json");
      if (!v) continue;
      items.push({ id: k.name.split(":")[2], from: v.from, kind: v.kind,
                   ts: v.ts, payload: v.payload });
    }
    items.sort((a, b) => a.ts - b.ts);
    return jsonRes({ ok: true, items });
  }

  if (url.pathname === "/mailbox/ack") {
    const err = validateMailboxAck(body);
    if (err) return jsonRes({ error: err }, 400);
    const reg = await kv.get("reg:" + body.code, "json");
    if (!reg) return jsonRes({ error: "not registered" }, 404);
    if (!(await verifyOwnSig(reg.pub, body.sig,
        `mailbox-ack|${body.code}|${body.ts}|${body.nonce}|${body.ids.join(",")}`)))
      return jsonRes({ error: "bad signature" }, 403);
    for (const id of body.ids) await kv.delete("mbox:" + body.code + ":" + id);
    return jsonRes({ ok: true, deleted: body.ids.length });
  }

  if (url.pathname === "/turn-credentials") {
    const err = validateTurn(body);
    if (err) return jsonRes({ error: err }, 400);
    if (!env.TURN_KEY_ID || !env.TURN_KEY_API_TOKEN)
      return jsonRes({ error: "turn not configured" }, 503);
    const reg = await kv.get("reg:" + body.code, "json");
    if (!reg) return jsonRes({ error: "not registered" }, 404);
    if (!(await verifyTurnSig(body, reg.pub)))
      return jsonRes({ error: "bad signature" }, 403);
    try {
      const res = await fetchFn(
        `https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`,
        {
          method: "POST",
          headers: {
            Authorization: "Bearer " + env.TURN_KEY_API_TOKEN,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ ttl: 86400 }),
        });
      if (!res.ok) return jsonRes({ error: "turn mint " + res.status }, 502);
      const json = await res.json();
      return jsonRes({ iceServers: json.iceServers || [] });
    } catch {
      return jsonRes({ error: "turn mint failed" }, 502);
    }
  }

  return jsonRes({ error: "not found" }, 404);
}

export default {
  fetch(request, env) { return handleRequest(request, env); },
};
