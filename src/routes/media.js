// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

const { RELAY_ORIGIN } = require("../config");
const { clientIp, perMinute } = require("../common");
const { relayHmacHex } = require("../crypto");
const { scrubLog } = require("../log");

const AUTH_RELAY_PATH = /^\/api\/files\/auth\.php$/;
const AUTH_RELAY_MAX = 64 * 1024;
const AUTH_RELAY_SLOTS = 32;
const AUTH_RELAY_SLOTS_PER_IP = 8;
const AUTH_RELAY_PER_MINUTE = 120;
const AUTH_RELAY_HEADERS = ["content-type", "accept"];
const AUTH_RELAY_REPLY_HEADERS = ["content-type", "cache-control"];
const AUTH_RELAY_TIMEOUT_MS = 30_000;

let busy = 0;
const busyByIp = new Map();

const failure = (reply, status, error) => reply.code(status).send({ success: false, error });

function holdSlot(req, reply, done) {
  const ip = clientIp(req);
  const held = busyByIp.get(ip) || 0;
  if (busy >= AUTH_RELAY_SLOTS || held >= AUTH_RELAY_SLOTS_PER_IP) {
    failure(reply, 503, "Serwer logowania jest zajęty — spróbuj za chwilę");
    return;
  }
  busy++;
  busyByIp.set(ip, held + 1);
  reply.raw.once("close", () => {
    busy--;
    const left = busyByIp.get(ip) - 1;
    if (left > 0) busyByIp.set(ip, left);
    else busyByIp.delete(ip);
  });
  done();
}

function clientTag(req) {
  const ip = clientIp(req);
  const exp = String(Date.now() + 120_000);
  return `${ip};${exp};${relayHmacHex(`relay|${ip}|${exp}`)}`;
}

function forwardedHeaders(req) {
  const headers = { "user-agent": "SinusChat-Relay", "x-sinuschat-client": clientTag(req) };
  for (const name of AUTH_RELAY_HEADERS) {
    if (typeof req.headers[name] === "string") headers[name] = req.headers[name];
  }
  return headers;
}

async function relayToAuth(req, reply) {
  const q = req.url.indexOf("?");
  const path = q < 0 ? req.url : req.url.slice(0, q);
  const query = q < 0 ? "" : req.url.slice(q);
  if (!AUTH_RELAY_PATH.test(path)) return failure(reply, 404, "Nie znaleziono");
  try {
    const res = await fetch(RELAY_ORIGIN + "auth.php" + query, {
      method: req.method,
      headers: forwardedHeaders(req),
      body: req.method === "POST" ? (Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0)) : undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(AUTH_RELAY_TIMEOUT_MS),
    });
    const headers = {};
    for (const name of AUTH_RELAY_REPLY_HEADERS) {
      const value = res.headers.get(name);
      if (value) headers[name] = value;
    }
    const body = Buffer.from(await res.arrayBuffer());
    return reply.code(res.status).headers(headers).send(body);
  } catch (e) {
    console.warn("[AUTH] przekaźnik:", scrubLog(e.message));
    return failure(reply, 502, "Serwer logowania nie odpowiada");
  }
}

async function authRelayRoutes(relay) {
  relay.removeAllContentTypeParsers();
  relay.addContentTypeParser("*", { parseAs: "buffer", bodyLimit: AUTH_RELAY_MAX }, (req, body, done) => {
    done(null, body);
  });

  relay.route({
    method: ["GET", "POST"],
    url: "/api/files/*",
    bodyLimit: AUTH_RELAY_MAX,
    config: perMinute(AUTH_RELAY_PER_MINUTE),
    onRequest: holdSlot,
    handler: relayToAuth,
  });
}

module.exports = { authRelayRoutes };
