// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

const { hybridKeyOk, hybridVerify, sha256Hex } = require("../crypto");
const { db } = require("../db");
const { b64ok, DAY_MS, perHour, perMinute, rememberBounded } = require("../common");

const MAX_MEMBERS = { group: 250, custom: 250, community: 1000 };
const KINDS = new Set(Object.keys(MAX_MEMBERS));
const PERM_KEYS = ["editSettings", "sendMessages", "addMembers", "callGroup", "noticeJoin", "noticeLeave", "noticeEmail", "noticeKey"];
const DEFAULT_PERMS = {
  group: { editSettings: true, sendMessages: true, addMembers: true, callGroup: true, noticeJoin: true, noticeLeave: true, noticeEmail: true, noticeKey: true },
  custom: { editSettings: false, sendMessages: true, addMembers: false, callGroup: true, noticeJoin: true, noticeLeave: true, noticeEmail: true, noticeKey: true },
  community: { editSettings: false, sendMessages: false, addMembers: true, callGroup: false, noticeJoin: false, noticeLeave: false, noticeEmail: false, noticeKey: false },
};
const ROLE_MEMBER = 0;
const ROLE_ADMIN = 1;
const ROLE_OWNER = 2;
const ID_RE = /^g_[0-9a-f]{32}$/;
const MEMBER_RE = /^[0-9a-f]{64}$/;
const SECRET_HASH_RE = /^[0-9a-f]{64}$/;
const ENC_MAX_B64 = 96 * 1024;
const SIG_WINDOW_MS = 5 * 60 * 1000;
const SEEN_MAX = 50000;
const LOG_PAGE = 500;
const INVITES_MAX = 100;
const seenSigs = new Map();
const OPS = new Set(["add", "remove", "role", "perms", "info", "invite", "uninvite", "unban", "key", "me", "dissolve"]);


function today() {
  const now = new Date();
  return Math.floor(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1) / DAY_MS);
}

function cleanPerms(kind, perms) {
  if (kind === "community") return { ...DEFAULT_PERMS.community };
  const base = { ...DEFAULT_PERMS[kind] };
  if (perms && typeof perms === "object") for (const k of PERM_KEYS) if (typeof perms[k] === "boolean") base[k] = perms[k];
  return base;
}

function decodeD(d) {
  if (typeof d !== "string" || !b64ok(d, 160 * 1024)) return null;
  try {
    return JSON.parse(Buffer.from(d, "base64").toString("utf8"));
  } catch (_) {
    return null;
  }
}

function signedText(method, path, ts, d) {
  return `${method} ${path} ${ts} ${d}`;
}

function freshSig(sig, ts) {
  const now = Date.now();
  if (!Number.isFinite(ts) || Math.abs(now - ts) > SIG_WINDOW_MS) return false;
  const id = sha256Hex(sig);
  if (seenSigs.has(id)) return false;
  rememberBounded(seenSigs, id, now, SEEN_MAX);
  return true;
}

function entrySigText(groupId, o, enc) {
  return `g2|${groupId}|${o}|${enc || ""}`;
}

async function groupOf(id, client = db) {
  const { rows } = await client.query("SELECT id, kind, perms, seq, member_count FROM g2_groups WHERE id=$1", [id]);
  if (!rows.length) return null;
  const g = rows[0];
  if (typeof g.perms === "string") g.perms = JSON.parse(g.perms);
  return g;
}

async function memberOf(groupId, memberId, client = db) {
  const { rows } = await client.query("SELECT member_id, member_key, role FROM g2_members WHERE group_id=$1 AND member_id=$2", [groupId, memberId]);
  return rows[0] || null;
}

async function authMember(req, groupId) {
  const memberId = String(req.headers["x-g2-member"] || "");
  const ts = Number(req.headers["x-g2-ts"]);
  const sig = String(req.headers["x-g2-sig"] || "");
  if (!MEMBER_RE.test(memberId) || !sig) return null;
  const member = await memberOf(groupId, memberId);
  if (!member) return null;
  req.g2BadAuth = true;
  const d = typeof req.body?.d === "string" ? req.body.d : "";
  const path = req.url.split("?")[0];
  if (!hybridVerify(member.member_key, signedText(req.method, path, ts, d), sig)) return null;
  if (!freshSig(sig, ts)) return null;
  req.g2BadAuth = false;
  return member;
}

function checkEntry(groupId, entry) {
  if (!entry || typeof entry !== "object" || typeof entry.o !== "string" || entry.o.length > 8192) return "Brak danych";
  try {
    entry.op = JSON.parse(entry.o);
  } catch (_) {
    return "Brak danych";
  }
  const op = entry.op;
  if (!op || typeof op !== "object" || !OPS.has(op.t)) return "Nieznana zmiana";
  if (entry.enc != null && !b64ok(entry.enc, ENC_MAX_B64)) return "Za duże dane";
  if (typeof entry.sig !== "string" || entry.sig.length > 4800) return "Brak podpisu";
  return null;
}

function canAdmin(member) {
  return member.role >= ROLE_ADMIN;
}

async function applyOp(client, group, author, op, joining) {
  const id = group.id;
  const kind = group.kind;
  switch (op.t) {
    case "add": {
      if (!MEMBER_RE.test(op.m) || !hybridKeyOk(op.k)) return "Nieprawidłowy członek";
      if (!joining) {
        if (!(canAdmin(author) || group.perms.addMembers !== false)) return "Tylko administrator";
      }
      const banned = await client.query("SELECT 1 FROM g2_bans WHERE group_id=$1 AND member_id=$2", [id, op.m]);
      if (banned.rows.length) return "Ta osoba została usunięta z grupy";
      if (group.member_count >= MAX_MEMBERS[kind]) return "Grupa jest pełna";
      const ins = await client.query(
        "INSERT INTO g2_members(group_id, member_id, member_key, role) VALUES($1,$2,$3,0) ON CONFLICT DO NOTHING",
        [id, op.m, op.k],
      );
      if (ins.rowCount) {
        group.member_count += 1;
        await client.query("UPDATE g2_groups SET member_count=member_count+1 WHERE id=$1", [id]);
      }
      return null;
    }
    case "remove": {
      if (!MEMBER_RE.test(op.m)) return "Nieprawidłowy członek";
      const target = await memberOf(id, op.m, client);
      if (!target) return "Nie ma takiego członka";
      const self = op.m === author.member_id;
      if (!self) {
        if (!canAdmin(author)) return "Tylko administrator";
        if (target.role === ROLE_OWNER) return "Nie można usunąć właściciela";
        if (target.role === ROLE_ADMIN && author.role !== ROLE_OWNER) return "Administratora usuwa tylko właściciel";
      }
      await client.query("DELETE FROM g2_members WHERE group_id=$1 AND member_id=$2", [id, op.m]);
      group.member_count -= 1;
      await client.query("UPDATE g2_groups SET member_count=GREATEST(member_count-1,0) WHERE id=$1", [id]);
      if (!self) {
        if (op.ban === true) await client.query("INSERT INTO g2_bans(group_id, member_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [id, op.m]);
        await client.query("DELETE FROM g2_invites WHERE group_id=$1", [id]);
      }
      return null;
    }
    case "role": {
      if (!MEMBER_RE.test(op.m) || ![ROLE_MEMBER, ROLE_ADMIN].includes(op.r)) return "Nieprawidłowa rola";
      const target = await memberOf(id, op.m, client);
      if (!target || target.role === ROLE_OWNER) return "Nie można zmienić tej roli";
      if (!canAdmin(author)) return "Tylko administrator";
      if (target.role === ROLE_ADMIN && op.r === ROLE_MEMBER && author.role !== ROLE_OWNER && op.m !== author.member_id) {
        return "Administratora odwołuje tylko właściciel";
      }
      await client.query("UPDATE g2_members SET role=$3 WHERE group_id=$1 AND member_id=$2", [id, op.m, op.r]);
      return null;
    }
    case "perms": {
      if (kind === "community") return "Ustawień społeczności nie można zmienić";
      if (!canAdmin(author)) return "Tylko administrator";
      const perms = cleanPerms(kind, { ...group.perms, ...(op.p || {}) });
      await client.query("UPDATE g2_groups SET perms=$2 WHERE id=$1", [id, JSON.stringify(perms)]);
      group.perms = perms;
      return null;
    }
    case "info": {
      if (!(canAdmin(author) || (kind !== "community" && group.perms.editSettings !== false))) return "Tylko administrator";
      return null;
    }
    case "invite": {
      if (!canAdmin(author) && group.perms.addMembers === false) return "Tylko administrator";
      if (!SECRET_HASH_RE.test(op.h)) return "Nieprawidłowe zaproszenie";
      const { rows } = await client.query("SELECT COUNT(*)::int AS n FROM g2_invites WHERE group_id=$1", [id]);
      if (rows[0].n >= INVITES_MAX) return "Za dużo aktywnych zaproszeń";
      await client.query("INSERT INTO g2_invites(group_id, secret_hash, once) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", [id, op.h, op.once === true]);
      return null;
    }
    case "uninvite": {
      if (!canAdmin(author)) return "Tylko administrator";
      if (op.h === "*") await client.query("DELETE FROM g2_invites WHERE group_id=$1", [id]);
      else if (SECRET_HASH_RE.test(op.h)) await client.query("DELETE FROM g2_invites WHERE group_id=$1 AND secret_hash=$2", [id, op.h]);
      else return "Nieprawidłowe zaproszenie";
      return null;
    }
    case "unban": {
      if (!canAdmin(author)) return "Tylko administrator";
      if (!MEMBER_RE.test(op.m)) return "Nieprawidłowy członek";
      await client.query("DELETE FROM g2_bans WHERE group_id=$1 AND member_id=$2", [id, op.m]);
      return null;
    }
    case "key":
      return canAdmin(author) ? null : "Tylko administrator";
    case "me":
      return null;
    case "dissolve":
      return author.role === ROLE_OWNER ? null : "Tylko właściciel";
    default:
      return "Nieznana zmiana";
  }
}

async function appendEntry(client, group, authorId, entry) {
  const seq = group.seq + 1;
  await client.query("INSERT INTO g2_log(group_id, seq, author, op, enc, sig) VALUES($1,$2,$3,$4,$5,$6)", [
    group.id,
    seq,
    authorId,
    entry.o,
    entry.enc ? Buffer.from(entry.enc, "base64") : null,
    entry.sig,
  ]);
  await client.query("UPDATE g2_groups SET seq=$2, last_active_day=$3 WHERE id=$1", [group.id, seq, today()]);
  group.seq = seq;
  return seq;
}

async function dissolve(client, id) {
  for (const t of ["g2_log", "g2_invites", "g2_bans", "g2_members"]) await client.query(`DELETE FROM ${t} WHERE group_id=$1`, [id]);
  await client.query("DELETE FROM g2_groups WHERE id=$1", [id]);
}

async function noOwnerLeft(client, id) {
  const { rows } = await client.query("SELECT 1 FROM g2_members WHERE group_id=$1 AND role>=1 LIMIT 1", [id]);
  return !rows.length;
}

async function inTx(fn) {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const out = await fn(client);
    await client.query(out?.error ? "ROLLBACK" : "COMMIT");
    return out;
  } catch (e) {
    await client.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

function g2Routes(app) {
  app.get("/api/g2/limits", async () => ({ max: MAX_MEMBERS, perms: DEFAULT_PERMS }));

  app.post("/api/g2/create", { config: perHour(20) }, async (req, reply) => {
    const body = decodeD(req.body?.d);
    if (!body || !KINDS.has(body.kind) || !MEMBER_RE.test(body.m) || !hybridKeyOk(body.k)) {
      return reply.code(400).send({ error: "Brak danych" });
    }
    const id = typeof body.id === "string" && ID_RE.test(body.id) ? body.id : null;
    if (!id) return reply.code(400).send({ error: "Brak grupy" });
    const err = checkEntry(id, body.entry);
    if (err) return reply.code(400).send({ error: err });
    if (body.entry.op.t !== "info") return reply.code(400).send({ error: "Pierwsza zmiana musi opisywać grupę" });
    if (!hybridVerify(body.k, entrySigText(id, body.entry.o, body.entry.enc), body.entry.sig)) {
      return reply.code(400).send({ error: "Zły podpis zmiany" });
    }
    if (await groupOf(id)) return reply.code(409).send({ error: "Grupa już istnieje" });
    const perms = cleanPerms(body.kind, body.perms);
    const out = await inTx(async (client) => {
      await client.query("INSERT INTO g2_groups(id, kind, perms, seq, member_count, last_active_day) VALUES($1,$2,$3,0,1,$4)", [
        id,
        body.kind,
        JSON.stringify(perms),
        today(),
      ]);
      await client.query("INSERT INTO g2_members(group_id, member_id, member_key, role) VALUES($1,$2,$3,2)", [id, body.m, body.k]);
      const group = { id, kind: body.kind, perms, seq: 0, member_count: 1 };
      await appendEntry(client, group, body.m, body.entry);
      return { id, seq: group.seq };
    });
    return { ok: true, groupId: out.id, seq: out.seq, max: MAX_MEMBERS[body.kind], perms };
  });

  app.post("/api/g2/:id/log", { config: perMinute(120) }, async (req, reply) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) return reply.code(400).send({ error: "Brak grupy" });
    const group = await groupOf(id);
    if (!group) return reply.code(404).send({ error: "Grupa nie istnieje", code: "group_gone" });
    const body = decodeD(req.body?.d) || {};
    let allowed = !!(await authMember(req, id));
    if (!allowed && typeof body.invite === "string" && body.invite.length <= 128) {
      const { rows } = await db.query("SELECT 1 FROM g2_invites WHERE group_id=$1 AND secret_hash=$2", [id, sha256Hex(body.invite)]);
      allowed = rows.length > 0;
    }
    if (!allowed && req.g2BadAuth) return reply.code(401).send({ error: "Nieważny podpis", code: "bad_auth" });
    if (!allowed) return reply.code(403).send({ error: "Brak dostępu", code: "not_member" });
    const since = Math.max(0, Number(body.since) || 0);
    const [log, members] = await Promise.all([
      db.query("SELECT seq, author, op, enc, sig FROM g2_log WHERE group_id=$1 AND seq>$2 ORDER BY seq LIMIT $3", [id, since, LOG_PAGE]),
      db.query("SELECT member_id, member_key, role FROM g2_members WHERE group_id=$1", [id]),
    ]);
    await db.query("UPDATE g2_groups SET last_active_day=$2 WHERE id=$1 AND COALESCE(last_active_day,0)<>$2", [id, today()]).catch(() => {});
    return {
      kind: group.kind,
      perms: group.perms,
      seq: group.seq,
      max: MAX_MEMBERS[group.kind],
      count: group.member_count,
      members: members.rows.map((m) => ({ m: m.member_id, k: m.member_key, r: m.role })),
      log: log.rows.map((e) => ({
        seq: e.seq,
        a: e.author,
        o: e.op,
        enc: e.enc ? e.enc.toString("base64") : null,
        sig: e.sig,
      })),
    };
  });

  app.post("/api/g2/:id/change", { config: perMinute(60) }, async (req, reply) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) return reply.code(400).send({ error: "Brak grupy" });
    const author = await authMember(req, id);
    if (!author && req.g2BadAuth) return reply.code(401).send({ error: "Nieważny podpis", code: "bad_auth" });
    if (!author) return reply.code(403).send({ error: "Brak dostępu", code: "not_member" });
    const entry = decodeD(req.body?.d);
    const err = checkEntry(id, entry);
    if (err) return reply.code(400).send({ error: err });
    if (!hybridVerify(author.member_key, entrySigText(id, entry.o, entry.enc), entry.sig)) {
      return reply.code(400).send({ error: "Zły podpis zmiany" });
    }
    const out = await inTx(async (client) => {
      await client.query("SELECT 1 FROM g2_groups WHERE id=$1 FOR UPDATE", [id]);
      const group = await groupOf(id, client);
      if (!group) return { error: "Grupa nie istnieje", status: 404 };
      const current = await memberOf(id, author.member_id, client);
      if (!current) return { error: "Brak dostępu", status: 403 };
      const refusal = await applyOp(client, group, current, entry.op, false);
      if (refusal) return { error: refusal, status: 403 };
      if (entry.op.t === "dissolve") {
        await dissolve(client, id);
        return { dissolved: true };
      }
      const seq = await appendEntry(client, group, author.member_id, entry);
      if (entry.op.t === "remove" && (await noOwnerLeft(client, id))) {
        await dissolve(client, id);
        return { dissolved: true, seq };
      }
      return { seq };
    });
    if (out.error) return reply.code(out.status || 403).send({ error: out.error });
    return { ok: true, ...out };
  });

  app.post("/api/g2/:id/join", { config: perHour(20) }, async (req, reply) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) return reply.code(400).send({ error: "Brak grupy" });
    const body = decodeD(req.body?.d);
    if (!body || typeof body.invite !== "string" || body.invite.length > 128) return reply.code(400).send({ error: "Brak danych" });
    const entry = body.entry;
    const err = checkEntry(id, entry);
    if (err) return reply.code(400).send({ error: err });
    const op = entry.op;
    if (op.t !== "add" || !MEMBER_RE.test(op.m) || !hybridKeyOk(op.k)) return reply.code(400).send({ error: "Nieprawidłowe dołączenie" });
    if (!hybridVerify(op.k, entrySigText(id, entry.o, entry.enc), entry.sig)) return reply.code(400).send({ error: "Zły podpis zmiany" });
    const out = await inTx(async (client) => {
      await client.query("SELECT 1 FROM g2_groups WHERE id=$1 FOR UPDATE", [id]);
      const group = await groupOf(id, client);
      if (!group) return { error: "Grupa nie istnieje", status: 404 };
      const inv = await client.query("SELECT once FROM g2_invites WHERE group_id=$1 AND secret_hash=$2", [id, sha256Hex(body.invite)]);
      if (!inv.rows.length) return { error: "Link nie działa", status: 410, code: "group_invite_invalid" };
      const already = await memberOf(id, op.m, client);
      if (already) return { seq: group.seq, already: true };
      const joiner = { member_id: op.m, member_key: op.k, role: ROLE_MEMBER };
      const refusal = await applyOp(client, group, joiner, op, true);
      if (refusal) return { error: refusal, status: 403 };
      const seq = await appendEntry(client, group, op.m, entry);
      if (inv.rows[0].once) await client.query("DELETE FROM g2_invites WHERE group_id=$1 AND secret_hash=$2", [id, sha256Hex(body.invite)]);
      return { seq };
    });
    if (out.error) return reply.code(out.status || 403).send({ error: out.error, code: out.code });
    return { ok: true, ...out };
  });
}

async function purgeIdleG2Groups(idleDays) {
  const { rows } = await db.query("SELECT id FROM g2_groups WHERE COALESCE(last_active_day,0) < $1 LIMIT 500", [today() - idleDays]);
  for (const r of rows) await inTx((client) => dissolve(client, r.id)).catch(() => {});
  return rows.length;
}

module.exports = { g2Routes, purgeIdleG2Groups, MAX_MEMBERS };
