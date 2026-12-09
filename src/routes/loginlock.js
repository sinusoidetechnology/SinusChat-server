// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

const { sameHex, sha256Hex } = require("../crypto");
const { db } = require("../db");
const { b64ok, DAY_MS, isHash, perHour, perMinute, rememberBounded } = require("../common");
const { authProofKind, requireAuth } = require("./auth");
const { deliverRow } = require("./messages");

const LOCK_DAYS = new Set([7, 12, 30]);
const REJECT_COOLDOWN_MS = DAY_MS;
const REJECTED_MAX_TRACKED = 20000;
const rejectedAt = new Map();
const BAD_TOKEN_MAX = 10;
const badTokens = new Map();

function badCount(hash, now) {
  const b = badTokens.get(hash);
  return b && now - b.at < DAY_MS ? b.n : 0;
}

function noteBad(hash, now) {
  const b = badTokens.get(hash);
  const fresh = b && now - b.at < DAY_MS;
  rememberBounded(badTokens, hash, { n: fresh ? b.n + 1 : 1, at: fresh ? b.at : now }, REJECTED_MAX_TRACKED);
}

function tokenOk(token) {
  return typeof token === "string" && b64ok(token, 64) && Buffer.from(token, "base64").length === 32;
}

function lockHash(token) {
  return sha256Hex(Buffer.from(token, "base64"));
}

async function lockOf(hash) {
  const { rows } = await db.query("SELECT login_lock, login_lock_days, login_request_at, account_kind FROM users WHERE email_hash=$1", [hash]);
  return rows[0] || null;
}

function recentlyRejected(hash, now) {
  const at = rejectedAt.get(hash);
  return !!at && now - at < REJECT_COOLDOWN_MS;
}

async function dropRequestRows(hash) {
  await db.query("DELETE FROM messages WHERE recipient_hash=$1 AND kind='login_request'", [hash]).catch(() => {});
}

async function announceRequest(hash, at) {
  const payload = Buffer.from(JSON.stringify({ at }), "utf8");
  const id = `lr_${at}`;
  const { rowCount } = await db.query(
    `INSERT INTO messages(id,conversation_id,sender_hash,recipient_hash,kind,payload,created_at)
     VALUES($1,'',NULL,$2,'login_request',$3,$4) ON CONFLICT(id) DO NOTHING`,
    [id, hash, payload, at],
  );
  if (!rowCount) return;
  const frame = { type: "message", conversationId: "", id, kind: "login_request", payloadB64: payload.toString("base64"), createdAt: at };
  await deliverRow(hash, id, frame, "msg", at).catch(() => {});
}

function lockedReply(days, at, rejected, badKey, tooMany) {
  return {
    status: 423,
    body: {
      error: "Konto wymaga 12 słów",
      code: "login_locked",
      days,
      readyAt: at ? at + days * DAY_MS : null,
      rejected,
      badKey: !!badKey,
      tooMany: !!tooMany,
    },
  };
}

async function checkLoginLock(hash, body) {
  const lock = await lockOf(hash);
  if (!lock?.login_lock || lock.account_kind === "anon") return null;
  const token = body?.loginLock;
  const now = Date.now();
  let badKey = false;
  let tooMany = false;
  if (tokenOk(token)) {
    if (badCount(hash, now) >= BAD_TOKEN_MAX) tooMany = true;
    else if (sameHex(lockHash(token), lock.login_lock)) return null;
    else {
      noteBad(hash, now);
      badKey = true;
    }
  }
  const days = Number(lock.login_lock_days) || 7;
  const at = Number(lock.login_request_at) || 0;
  if (at && now - at >= days * DAY_MS) return null;
  if (at) return lockedReply(days, at, false, badKey, tooMany);
  if (recentlyRejected(hash, now)) return lockedReply(days, null, true, badKey, tooMany);
  if (body?.startWait !== true) return lockedReply(days, null, false, badKey, tooMany);
  const { rowCount } = await db.query("UPDATE users SET login_request_at=$2 WHERE email_hash=$1 AND login_request_at IS NULL", [hash, now]);
  if (rowCount) await announceRequest(hash, now);
  return lockedReply(days, now, false, badKey, tooMany);
}

async function finishLoginRequest(hash) {
  await db.query("UPDATE users SET login_request_at=NULL WHERE email_hash=$1 AND login_request_at IS NOT NULL", [hash]).catch(() => {});
  await dropRequestRows(hash);
}

async function lockDaysOf(hash) {
  const lock = await lockOf(hash).catch(() => null);
  return lock?.login_lock ? Number(lock.login_lock_days) || 7 : 0;
}

function loginLockRoutes(app) {
  app.post("/api/login-lock/check", { config: perMinute(20) }, async (req, reply) => {
    const { emailHash, authProof } = req.body || {};
    if (!isHash(emailHash) || authProofKind(authProof, emailHash) !== "email") {
      return reply.code(401).send({ error: "Brak potwierdzenia e-maila", code: "email_verification_required" });
    }
    const locked = await checkLoginLock(emailHash, req.body);
    if (locked) return reply.code(locked.status).send(locked.body);
    return { ok: true };
  });

  app.get("/api/user/login-lock", { preHandler: requireAuth, config: perMinute(30) }, async (req) => {
    const lock = await lockOf(req.auth.sub);
    return {
      on: !!lock?.login_lock,
      days: lock?.login_lock ? Number(lock.login_lock_days) || 7 : 0,
      requestAt: Number(lock?.login_request_at) || null,
    };
  });

  app.post("/api/user/login-lock", { preHandler: requireAuth, config: perHour(30) }, async (req, reply) => {
    const hash = req.auth.sub;
    const lock = await lockOf(hash);
    if (!lock) return reply.code(404).send({ error: "Brak konta" });
    if (lock.account_kind === "anon") return reply.code(409).send({ error: "Konto bez e-maila", code: "anon_account" });
    if (req.body?.off === true) {
      await db.query("UPDATE users SET login_lock=NULL, login_lock_days=NULL, login_request_at=NULL WHERE email_hash=$1", [hash]);
      await dropRequestRows(hash);
      return { ok: true, on: false, days: 0 };
    }
    const token = req.body?.token;
    const days = Number(req.body?.days);
    if (!tokenOk(token) || !LOCK_DAYS.has(days)) return reply.code(400).send({ error: "Nieprawidłowe dane" });
    await db.query("UPDATE users SET login_lock=$2, login_lock_days=$3 WHERE email_hash=$1", [hash, lockHash(token), days]);
    return { ok: true, on: true, days };
  });

  app.post("/api/user/login-request/reject", { preHandler: requireAuth, config: perMinute(10) }, async (req) => {
    const hash = req.auth.sub;
    const { rowCount } = await db.query("UPDATE users SET login_request_at=NULL WHERE email_hash=$1 AND login_request_at IS NOT NULL", [hash]);
    if (rowCount) rememberBounded(rejectedAt, hash, Date.now(), REJECTED_MAX_TRACKED);
    await dropRequestRows(hash);
    return { ok: true, rejected: rowCount > 0 };
  });
}

module.exports = { checkLoginLock, finishLoginRequest, lockDaysOf, loginLockRoutes };
