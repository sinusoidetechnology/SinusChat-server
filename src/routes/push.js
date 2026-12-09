// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

const fs = require("fs");
const nodeCrypto = require("crypto");
const dns = require("dns");
const https = require("https");
const net = require("net");

const { FCM_SERVICE_ACCOUNT_FILE, NTFY_BASE } = require("../config");
const { randomHex, signRs256 } = require("../crypto");
const { db } = require("../db");
const { DAY_MS, perHour, perMinute } = require("../common");
const { scrubLog } = require("../log");
const { requireAuth } = require("./auth");

const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const PUSH_PREF_CACHE_MAX = 5000;
const NTFY_TOPIC_CACHE_MAX = 50000;
const PUSH_TIMEOUT_MS = 10_000;
const WAKE_COOLDOWN_MS = 3_000;
// Pilne budzenia idą jako FCM HIGH z data.w="1"; pozostałe (np. ciche ramki "quiet", klucze grup)
// jako NORMAL z w="0", żeby nie zużywać limitu pilnych pushy na Androidzie.
const URGENT_WAKE_KINDS = new Set(["msg", "group_attach", "sealed", "call", "kicked", "expiry_notice"]);
// Budzenie o wiadomości jest ważne tak długo, jak wiadomość czeka w kolejce (24 h); o połączeniu 2 min.
const FCM_WAKE_TTL = Math.round(DAY_MS / 1000) + "s";
const FCM_CALL_TTL = "120s";
// Tych rodzajów nie scalamy w oknie WAKE_COOLDOWN_MS — muszą dotrzeć od razu.
const IMMEDIATE_WAKE_KINDS = new Set(["call", "kicked"]);

const isUrgentWake = (kind) => URGENT_WAKE_KINDS.has(kind || "msg");

const ntfyTopicCache = new Map();
const pushPrefCache = new Map();
let fcmAccountCache;
const wakeWindows = new Map();
let fcmAccessToken = null;
let fcmTokenRequest = null;

function legacyTopicFor(userHash) {
  return "sinuschat_" + String(userHash).substring(0, 32);
}

function ntfyTopicFor(userHash) {
  return ntfyTopicCache.get(userHash) || legacyTopicFor(userHash);
}

async function loadNtfyTopic(userHash) {
  try {
    const { rows } = await db.query("SELECT ntfy_topic FROM users WHERE email_hash=$1", [userHash]);
    if (rows[0]?.ntfy_topic) ntfyTopicCache.set(userHash, rows[0].ntfy_topic);
  } catch (_) {}
}

async function ensureUserNtfyTopic(userHash) {
  const cached = ntfyTopicCache.get(userHash);
  if (cached) return cached;
  const legacy = legacyTopicFor(userHash);
  const { rows } = await db.query("SELECT ntfy_topic FROM users WHERE email_hash=$1", [userHash]);
  if (!rows.length) return legacy;
  let topic = rows[0].ntfy_topic;
  if (!topic || topic === legacy) {
    const updated = await db.query(
      `UPDATE users SET ntfy_topic = CASE WHEN ntfy_topic IS NULL OR ntfy_topic = $3 THEN $2 ELSE ntfy_topic END
        WHERE email_hash=$1 RETURNING ntfy_topic`,
      [userHash, "sinuschat_" + randomHex(24), legacy],
    );
    topic = updated.rows[0]?.ntfy_topic || legacy;
  }
  if (ntfyTopicCache.size > NTFY_TOPIC_CACHE_MAX) ntfyTopicCache.clear();
  ntfyTopicCache.set(userHash, topic);
  return topic;
}

async function pushViaNtfy(userHash, kind) {
  let topic;
  try {
    topic = await ensureUserNtfyTopic(userHash);
  } catch (_) {
    topic = ntfyTopicFor(userHash);
  }
  const headers = { "Content-Type": "text/plain" };
  if (kind === "call") {
    headers["X-Priority"] = "max";
    headers["X-Tags"] = "phone";
  }
  fetch(`${NTFY_BASE}/${topic}`, {
    method: "POST",
    headers,
    body: kind || "msg",
    signal: AbortSignal.timeout(PUSH_TIMEOUT_MS),
  }).catch(() => {});
}

function readFcmAccount() {
  if (!FCM_SERVICE_ACCOUNT_FILE) return null;
  try {
    const account = JSON.parse(fs.readFileSync(FCM_SERVICE_ACCOUNT_FILE, "utf8"));
    if (account.client_email && account.private_key && account.project_id) return account;
    console.warn("[FCM] niekompletny plik konta usługi");
  } catch (e) {
    console.warn("[FCM] nie można wczytać konta usługi:", scrubLog(e.message));
  }
  return null;
}

function fcmAccount() {
  if (fcmAccountCache === undefined) fcmAccountCache = readFcmAccount();
  return fcmAccountCache;
}

const fcmAvailable = () => !!fcmAccount();

async function fcmRequestAccessToken(account, now) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const unsigned =
    b64({ alg: "RS256", typ: "JWT" }) +
    "." +
    b64({
      iss: account.client_email,
      scope: FCM_SCOPE,
      aud: GOOGLE_TOKEN_URL,
      iat: now,
      exp: now + 3600,
    });
  const res = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${unsigned}.${signRs256(unsigned, account.private_key)}`,
    }),
    signal: AbortSignal.timeout(PUSH_TIMEOUT_MS),
  });
  if (!res.ok) {
    console.warn("[FCM] token OAuth:", res.status);
    return null;
  }
  const { access_token: token, expires_in: expiresIn } = await res.json();
  fcmAccessToken = { token, exp: now + (Number(expiresIn) || 3600) };
  return token;
}

async function fcmGetAccessToken() {
  const account = fcmAccount();
  if (!account) return null;
  const now = Math.floor(Date.now() / 1000);
  if (fcmAccessToken && fcmAccessToken.exp - 60 > now) return fcmAccessToken.token;
  fcmTokenRequest ??= fcmRequestAccessToken(account, now).finally(() => {
    fcmTokenRequest = null;
  });
  return fcmTokenRequest;
}

async function sendFcm(userHash, fcmToken, kind) {
  const account = fcmAccount();
  if (!account || !fcmToken) return false;
  try {
    const access = await fcmGetAccessToken();
    if (!access) return false;
    const call = kind === "call";
    const urgent = isUrgentWake(kind);
    const res = await fetch(`https://fcm.googleapis.com/v1/projects/${account.project_id}/messages:send`, {
      method: "POST",
      headers: { Authorization: `Bearer ${access}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        message: {
          token: fcmToken,
          data: { w: urgent ? "1" : "0" },
          android: {
            priority: urgent ? "HIGH" : "NORMAL",
            ttl: call ? FCM_CALL_TTL : FCM_WAKE_TTL,
            collapse_key: call ? "call" : urgent ? "wake" : "quiet",
          },
        },
      }),
      signal: AbortSignal.timeout(PUSH_TIMEOUT_MS),
    });
    if (res.ok) return true;
    const body = await res.text().catch(() => "");
    if (res.status === 404 || body.includes("UNREGISTERED") || body.includes("INVALID_ARGUMENT")) {
      await db.query("UPDATE users SET fcm_token=NULL WHERE email_hash=$1", [userHash]).catch(() => {});
      pushPrefCache.delete(userHash);
    } else {
      console.warn("[FCM] send:", res.status);
    }
    return false;
  } catch (e) {
    console.warn("[FCM] send error:", scrubLog(e.message));
    return false;
  }
}

const WEBPUSH_TTL = Math.round(DAY_MS / 1000);
const WEBPUSH_CALL_TTL = 120;
const WEBPUSH_ENDPOINT_MAX = 1000;
const VAPID_SUBJECT = "https://sinusoide.pl";
let vapidKeys = null;
let vapidLoading = null;

async function loadVapid() {
  const { rows } = await db.query("SELECT value FROM server_keys WHERE name='vapid'");
  let jwk = rows[0] ? JSON.parse(rows[0].value) : null;
  if (!jwk) {
    const { privateKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    jwk = privateKey.export({ format: "jwk" });
    await db.query("INSERT INTO server_keys(name, value) VALUES('vapid', $1) ON CONFLICT (name) DO NOTHING", [JSON.stringify(jwk)]);
    const again = await db.query("SELECT value FROM server_keys WHERE name='vapid'");
    jwk = JSON.parse(again.rows[0].value);
  }
  const privateKey = nodeCrypto.createPrivateKey({ key: jwk, format: "jwk" });
  const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
  return { privateKey, publicB64: pub.toString("base64url") };
}

async function vapid() {
  if (vapidKeys) return vapidKeys;
  vapidLoading ??= loadVapid().then((k) => (vapidKeys = k)).finally(() => {
    vapidLoading = null;
  });
  return vapidLoading;
}

function vapidJwt(keys, audience) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const unsigned = b64({ typ: "JWT", alg: "ES256" }) + "." +
    b64({ aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: VAPID_SUBJECT });
  const sig = nodeCrypto.sign("sha256", Buffer.from(unsigned), { key: keys.privateKey, dsaEncoding: "ieee-p1363" });
  return unsigned + "." + sig.toString("base64url");
}

function encryptWebPush(p256dh, auth, plain) {
  const uaPublic = Buffer.from(p256dh, "base64url");
  const authSecret = Buffer.from(auth, "base64url");
  const ecdh = nodeCrypto.createECDH("prime256v1");
  const asPublic = ecdh.generateKeys();
  const shared = ecdh.computeSecret(uaPublic);
  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0"), uaPublic, asPublic]);
  const ikm = Buffer.from(nodeCrypto.hkdfSync("sha256", shared, authSecret, keyInfo, 32));
  const salt = nodeCrypto.randomBytes(16);
  const cek = Buffer.from(nodeCrypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16));
  const nonce = Buffer.from(nodeCrypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12));
  const cipher = nodeCrypto.createCipheriv("aes-128-gcm", cek, nonce);
  const body = Buffer.concat([cipher.update(Buffer.concat([plain, Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const header = Buffer.alloc(21);
  salt.copy(header, 0);
  header.writeUInt32BE(4096, 16);
  header[20] = asPublic.length;
  return Buffer.concat([header, asPublic, body]);
}

function privateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19));
  }
  const v = ip.toLowerCase();
  if (v.startsWith("::ffff:")) return privateAddress(v.slice(7));
  return v === "::" || v === "::1" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe8") ||
    v.startsWith("fe9") || v.startsWith("fea") || v.startsWith("feb") || v.startsWith("ff");
}

function publicLookup(hostname, options, callback) {
  dns.lookup(hostname, { all: true }, (err, addresses) => {
    if (err) return callback(err);
    const ok = addresses.filter((a) => !privateAddress(a.address));
    if (!ok.length || ok.length !== addresses.length) return callback(new Error("blocked address"));
    if (options && options.all) return callback(null, ok);
    callback(null, ok[0].address, ok[0].family);
  });
}

function validEndpoint(raw) {
  if (typeof raw !== "string" || !raw || raw.length > WEBPUSH_ENDPOINT_MAX) return null;
  let url;
  try {
    url = new URL(raw);
  } catch (_) {
    return null;
  }
  if (url.protocol !== "https:" || url.username || url.password) return null;
  if (url.port && url.port !== "443") return null;
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") || !host.includes(".")) return null;
  return url.toString();
}

const validKeyPart = (s, len) => typeof s === "string" && /^[A-Za-z0-9_-]+=*$/.test(s) &&
  Buffer.from(s, "base64url").length === len;

function postWebPush(endpoint, headers, body) {
  return new Promise((resolve) => {
    const req = https.request(endpoint, {
      method: "POST",
      headers: { ...headers, "Content-Length": body.length },
      lookup: publicLookup,
      timeout: PUSH_TIMEOUT_MS,
    }, (res) => {
      res.resume();
      resolve(res.statusCode || 0);
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", () => resolve(0));
    req.end(body);
  });
}

async function sendWebPush(userHash, pref, kind) {
  if (!pref.endpoint || !pref.p256dh || !pref.auth) return false;
  try {
    const keys = await vapid();
    const call = kind === "call";
    const urgent = isUrgentWake(kind);
    const body = encryptWebPush(pref.p256dh, pref.auth, Buffer.from(JSON.stringify({ w: urgent ? "1" : "0" })));
    const audience = new URL(pref.endpoint).origin;
    const status = await postWebPush(pref.endpoint, {
      TTL: String(call ? WEBPUSH_CALL_TTL : WEBPUSH_TTL),
      Urgency: urgent ? "high" : "normal",
      Topic: call ? "call" : urgent ? "wake" : "quiet",
      "Content-Type": "application/octet-stream",
      "Content-Encoding": "aes128gcm",
      Authorization: `vapid t=${vapidJwt(keys, audience)}, k=${keys.publicB64}`,
    }, body);
    if (status >= 200 && status < 300) return true;
    if (status === 404 || status === 410) {
      await db.query(
        "UPDATE users SET push_mode='ntfy', webpush_endpoint=NULL, webpush_p256dh=NULL, webpush_auth=NULL WHERE email_hash=$1",
        [userHash],
      ).catch(() => {});
      pushPrefCache.delete(userHash);
    } else {
      console.warn("[WebPush] send:", status);
    }
    return false;
  } catch (e) {
    console.warn("[WebPush] send error:", scrubLog(e.message));
    return false;
  }
}

async function pushPrefFor(userHash) {
  const cached = pushPrefCache.get(userHash);
  if (cached) return cached;
  let pref = { mode: "ntfy", token: null };
  try {
    const { rows } = await db.query(
      "SELECT push_mode, fcm_token, webpush_endpoint, webpush_p256dh, webpush_auth FROM users WHERE email_hash=$1",
      [userHash],
    );
    const r = rows[0];
    if (r?.push_mode === "webpush") {
      pref = { mode: "webpush", endpoint: r.webpush_endpoint, p256dh: r.webpush_p256dh, auth: r.webpush_auth };
    } else if (r) {
      pref = { mode: r.push_mode === "fcm" ? "fcm" : "ntfy", token: r.fcm_token || null };
    }
  } catch (_) {}
  if (pushPrefCache.size > PUSH_PREF_CACHE_MAX) pushPrefCache.clear();
  pushPrefCache.set(userHash, pref);
  return pref;
}

function rememberPushPref(userHash, pref) {
  pushPrefCache.set(userHash, pref);
}

async function sendWake(userHash, kind) {
  const pref = await pushPrefFor(userHash);
  if (pref.mode === "fcm" && pref.token && fcmAvailable() && (await sendFcm(userHash, pref.token, kind))) return;
  if (pref.mode === "webpush" && (await sendWebPush(userHash, pref, kind))) return;
  return pushViaNtfy(userHash, kind);
}

function closeWakeWindow(userHash) {
  const window = wakeWindows.get(userHash);
  wakeWindows.delete(userHash);
  if (window?.repeat) wakeUser(userHash, window.repeat).catch(() => {});
}

// Budzenia jednego konta są scalane w oknie WAKE_COOLDOWN_MS: pierwsze idzie od razu, kolejne
// najwyżej raz po zamknięciu okna. Pilne budzenie po cichym nie czeka — wychodzi od razu.
async function wakeUser(userHash, kind = "msg") {
  if (IMMEDIATE_WAKE_KINDS.has(kind)) return sendWake(userHash, kind);
  const urgent = isUrgentWake(kind);
  const window = wakeWindows.get(userHash);
  if (!window) {
    wakeWindows.set(userHash, { urgent, repeat: null });
    setTimeout(closeWakeWindow, WAKE_COOLDOWN_MS, userHash).unref();
    return sendWake(userHash, kind);
  }
  if (urgent && !window.urgent) {
    window.urgent = true;
    return sendWake(userHash, kind);
  }
  if (!window.repeat || (urgent && !isUrgentWake(window.repeat))) window.repeat = kind;
}

function forgetPushState(userHash) {
  ntfyTopicCache.delete(userHash);
  pushPrefCache.delete(userHash);
}

function pushRoutes(app) {
  app.post("/api/user/ntfy-topic", { preHandler: requireAuth }, async (req) => {
    const ntfyTopic = await ensureUserNtfyTopic(req.auth.sub);
    return { ok: true, ntfyTopic };
  });

  app.get("/api/push/config", { preHandler: requireAuth, config: perMinute(30) }, async () => {
    let webpush = null;
    try {
      webpush = (await vapid()).publicB64;
    } catch (e) {
      console.warn("[WebPush] VAPID:", scrubLog(e.message));
    }
    return { fcm: fcmAvailable(), webpush: !!webpush, vapid: webpush };
  });

  app.post("/api/user/push", { preHandler: requireAuth, config: perHour(30) }, async (req, reply) => {
    const myHash = req.auth.sub;
    if (req.body?.mode === "webpush") {
      const endpoint = validEndpoint(req.body.endpoint);
      const { p256dh, auth } = req.body;
      if (!endpoint || !validKeyPart(p256dh, 65) || Buffer.from(p256dh, "base64url")[0] !== 4 || !validKeyPart(auth, 16)) {
        return reply.code(400).send({ error: "Nieprawidłowy adres powiadomień" });
      }
      try {
        await db.query(
          `UPDATE users SET push_mode='webpush', fcm_token=NULL, webpush_endpoint=$2, webpush_p256dh=$3, webpush_auth=$4
            WHERE email_hash=$1`,
          [myHash, endpoint, p256dh, auth],
        );
      } catch (e) {
        return reply.code(500).send({ error: "Błąd zapisu" });
      }
      rememberPushPref(myHash, { mode: "webpush", endpoint, p256dh, auth });
      return { ok: true, mode: "webpush" };
    }
    const mode = req.body?.mode === "fcm" ? "fcm" : "ntfy";
    let token = null;
    if (mode === "fcm") {
      if (!fcmAvailable()) return reply.code(409).send({ error: "fcm_unavailable" });
      token = typeof req.body?.token === "string" ? req.body.token.trim() : "";
      if (!token || token.length > 4096 || !/^[A-Za-z0-9_:\-]+$/.test(token)) {
        return reply.code(400).send({ error: "Nieprawidłowy token" });
      }
    }
    try {
      await db.query(
        "UPDATE users SET push_mode=$2, fcm_token=$3, webpush_endpoint=NULL, webpush_p256dh=NULL, webpush_auth=NULL WHERE email_hash=$1",
        [myHash, mode, token],
      );
    } catch (e) {
      return reply.code(500).send({ error: "Błąd zapisu" });
    }
    rememberPushPref(myHash, { mode, token });
    return { ok: true, mode };
  });
}

module.exports = { pushRoutes, wakeUser, loadNtfyTopic, ensureUserNtfyTopic, forgetPushState };
