"use strict";

const crypto = require("crypto");
const fs = require("fs");
const fsp = require("fs/promises");
const path = require("path");
const { Transform } = require("stream");
const { pipeline } = require("stream/promises");

const { FILES } = require("../config");
const { db } = require("../db");
const { DAY_MS, HOUR_MS, perMinute } = require("../common");
const { sameHex, sha256Hex, uploadHmacHex } = require("../crypto");
const { scrubLog } = require("../log");
const storage = require("../files/storage");
const { requireAuth } = require("./auth");

const MB = 1024 * 1024;
const CHUNK = 16 * MB;
const SINGLE_MAX = CHUNK;
const CHUNKED_MAX = 160 * MB;
const AVATAR_MAX = 3 * MB;
const AVATAR_MIN = 4 + 12 + 16;
const DAILY_MAX = 2048 * MB;
const ATTACHMENT_TTL_MS = 24 * HOUR_MS;
const PARTIAL_TTL_MS = 6 * HOUR_MS;
const UPLOADS_PER_ACCOUNT = 12;
const HEX64 = /^[0-9a-f]{64}$/;
const FILE_ID = /^[0-9a-f]{32}$/;
const AVATAR_NAME = /^[0-9a-f]{32}\.bin$/;

const uploads = new Map();

class FileError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

const fail = (reply, status, error) => {
  if (reply.request.body && typeof reply.request.body.pipe === "function") reply.header("connection", "close");
  return reply.code(status).send({ success: false, error });
};

function randomId() {
  return crypto.randomBytes(16).toString("hex");
}

function clampDownloads(v) {
  const n = Number.parseInt(String(v ?? "1"), 10);
  return Number.isFinite(n) && n >= 1 && n <= 500 ? n : 1;
}

function reservedBytes() {
  let sum = 0;
  for (const u of uploads.values()) sum += u.total;
  return sum;
}

async function freeLocalBytes() {
  try {
    await fsp.mkdir(FILES.dir, { recursive: true });
    const { bavail, bsize } = await fsp.statfs(FILES.dir);
    return bavail * bsize;
  } catch (_) {
    return Number.MAX_SAFE_INTEGER;
  }
}

async function usedBytes(backend) {
  const { rows } = await db.query("SELECT COALESCE(SUM(size),0)::bigint AS s FROM files WHERE backend=$1", [backend]);
  return Number(rows[0].s);
}

async function hasRoom(bytes) {
  const used = (await usedBytes(storage.primaryName())) + reservedBytes();
  if (used + bytes > FILES.maxBytes) return false;
  return (await freeLocalBytes()) - bytes >= FILES.minFreeBytes;
}

async function spendDaily(account, bytes) {
  if (bytes > DAILY_MAX) return false;
  const tag = uploadHmacHex("quota|" + account).slice(0, 32);
  const day = Math.floor(Date.now() / DAY_MS);
  const { rows } = await db.query(
    `INSERT INTO file_quota(tag, day, bytes) VALUES ($1, $2, $3)
       ON CONFLICT (tag, day) DO UPDATE SET bytes = file_quota.bytes + EXCLUDED.bytes
       WHERE file_quota.bytes + EXCLUDED.bytes <= $4
     RETURNING bytes`,
    [tag, day, bytes, DAILY_MAX],
  );
  return rows.length > 0;
}

async function receive(stream, file, limit) {
  let got = 0;
  const counter = new Transform({
    transform(chunk, _enc, done) {
      got += chunk.length;
      if (got > limit) done(new FileError(413, "too_large"));
      else done(null, chunk);
    },
  });
  await fsp.mkdir(path.dirname(file), { recursive: true, mode: 0o750 });
  try {
    await pipeline(stream, counter, fs.createWriteStream(file, { flags: "wx", mode: 0o640 }));
  } catch (e) {
    await fsp.unlink(file).catch(() => {});
    throw e instanceof FileError ? e : new FileError(400, "broken_upload");
  }
  return got;
}

function declaredLength(req) {
  const n = Number(req.headers["content-length"]);
  return Number.isSafeInteger(n) && n > 0 ? n : 0;
}

async function startsWith(file, magic) {
  const fh = await fsp.open(file, "r");
  try {
    const buf = Buffer.alloc(magic.length);
    await fh.read(buf, 0, magic.length, 0);
    return buf.toString("latin1") === magic;
  } finally {
    await fh.close();
  }
}

async function saveAttachment(file, size, authHash, downloads) {
  const id = randomId();
  const backend = await storage.store(`att/${id}`, file, size);
  await db.query(
    "INSERT INTO files(id, backend, size, auth_hash, downloads_left, created_at) VALUES ($1,$2,$3,$4,$5,$6)",
    [id, backend, size, authHash, downloads, Date.now()],
  );
  return id;
}

async function dropAttachment(id, backend) {
  await db.query("DELETE FROM files WHERE id=$1", [id]);
  await storage.backend(backend).remove(`att/${id}`).catch((e) => console.warn("[FILES] kasowanie:", scrubLog(e.message)));
}

async function consume(id, tag) {
  const { rows } = await db.query(
    `UPDATE files SET downloads_left = downloads_left - 1,
            acked = CASE WHEN $2::text IS NULL THEN acked ELSE array_append(acked, $2::text) END
      WHERE id=$1 AND ($2::text IS NULL OR NOT ($2::text = ANY(acked)))
      RETURNING downloads_left, backend`,
    [id, tag],
  );
  if (rows.length && rows[0].downloads_left <= 0) await dropAttachment(id, rows[0].backend);
}

async function attachmentFor(req, reply) {
  const id = String(req.params.id || "");
  const given = String(req.headers["x-file-auth"] || "");
  if (!FILE_ID.test(id) || !HEX64.test(given)) {
    fail(reply, 400, "bad_request");
    return null;
  }
  const { rows } = await db.query("SELECT id, backend, size, auth_hash, created_at FROM files WHERE id=$1", [id]);
  const row = rows[0];
  if (!row || row.created_at < Date.now() - ATTACHMENT_TTL_MS) {
    fail(reply, 404, "gone");
    return null;
  }
  if (!sameHex(row.auth_hash, given)) {
    fail(reply, 403, "forbidden");
    return null;
  }
  return row;
}

function ownUpload(req, reply) {
  const u = uploads.get(String(req.params.id || ""));
  if (!u || u.owner !== req.auth.sub) {
    fail(reply, 404, "unknown_upload");
    return null;
  }
  u.touched = Date.now();
  return u;
}

function partPath(id, index) {
  return path.join(storage.partialDir, `${id}.${index}`);
}

async function dropUpload(id) {
  const u = uploads.get(id);
  uploads.delete(id);
  if (!u) return;
  for (let i = 0; i < u.parts; i++) await fsp.unlink(partPath(id, i)).catch(() => {});
}

function avatarUrl(kind, name) {
  return `${FILES.publicUrl}/api/${kind}/${name}`;
}

function userAvatarName(account) {
  return uploadHmacHex("avatar|" + account).slice(0, 32) + ".bin";
}

async function storeAvatar(req, reply, key) {
  const len = declaredLength(req);
  if (len && len > AVATAR_MAX) return fail(reply, 413, "too_large");
  if ((await freeLocalBytes()) - AVATAR_MAX < FILES.minFreeBytes) return fail(reply, 507, "storage_full");
  const tmp = path.join(storage.tempDir, randomId());
  const size = await receive(req.body, tmp, AVATAR_MAX);
  if (size < AVATAR_MIN || !(await startsWith(tmp, "SCA1"))) {
    await fsp.unlink(tmp).catch(() => {});
    return fail(reply, 415, "bad_file");
  }
  await storage.store(key, tmp, size);
  return null;
}

async function sendAvatar(req, reply, folder) {
  const name = String(req.params.name || "");
  if (!AVATAR_NAME.test(name)) return fail(reply, 404, "gone");
  const stream = await storage.readAny(`${folder}/${name}`);
  if (!stream) return fail(reply, 404, "gone");
  return reply
    .code(200)
    .header("content-type", "application/octet-stream")
    .header("cache-control", "private, max-age=3600")
    .send(stream);
}

function avatarNameOf(url, kind) {
  if (typeof url !== "string" || !url.startsWith(FILES.publicUrl + "/")) return null;
  const m = url.slice(FILES.publicUrl.length).match(new RegExp(`^/api/${kind}/([0-9a-f]{32}\\.bin)(?:\\?v=\\d{1,16})?$`));
  return m ? m[1] : null;
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const OWN_AVATAR_RE = new RegExp(`^${escapeRe(FILES.publicUrl)}/api/avatars/[0-9a-f]{32}\\.bin(\\?v=\\d{1,16})?$`);
const OWN_GROUP_AVATAR_RE = new RegExp(`^${escapeRe(FILES.publicUrl)}/api/group-avatars/[0-9a-f]{32}\\.bin(\\?v=\\d{1,16})?$`);

async function removeUserAvatar(account, url) {
  const names = new Set([userAvatarName(account)]);
  const own = avatarNameOf(url, "avatars");
  if (own) names.add(own);
  for (const name of names) await storage.removeEverywhere(`avatars/${name}`);
}

async function removeGroupAvatar(url) {
  const name = avatarNameOf(url, "group-avatars");
  if (name) await storage.removeEverywhere(`group-avatars/${name}`);
}

async function cleanupFiles() {
  try {
    const { rows } = await db.query("SELECT id, backend FROM files WHERE created_at < $1 LIMIT 5000", [Date.now() - ATTACHMENT_TTL_MS]);
    for (const r of rows) await dropAttachment(r.id, r.backend);
    if (rows.length) console.log("[FILES] wygasłe załączniki:", rows.length);
    await db.query("DELETE FROM file_quota WHERE day < $1", [Math.floor(Date.now() / DAY_MS) - 2]);
  } catch (e) {
    console.error("[FILES] sprzątanie:", scrubLog(e.message));
  }
  const cutoff = Date.now() - PARTIAL_TTL_MS;
  for (const [id, u] of uploads) if (u.touched < cutoff) await dropUpload(id);
  for (const dir of [storage.partialDir, storage.tempDir]) {
    let names = [];
    try {
      names = await fsp.readdir(dir);
    } catch (_) {
      continue;
    }
    for (const n of names) {
      const id = n.split(".")[0];
      if (dir === storage.partialDir && uploads.has(id)) continue;
      const f = path.join(dir, n);
      const st = await fsp.stat(f).catch(() => null);
      if (st && st.mtimeMs < cutoff) await fsp.unlink(f).catch(() => {});
    }
  }
}

function binaryRoutes(app) {
  app.removeAllContentTypeParsers();
  app.addContentTypeParser("*", (_req, payload, done) => done(null, payload));

  app.post("/api/attachments", { preHandler: requireAuth, config: perMinute(120) }, async (req, reply) => {
    const authHash = String(req.headers["x-file-auth"] || "");
    const len = declaredLength(req);
    if (!HEX64.test(authHash)) return fail(reply, 400, "bad_request");
    if (!len) return fail(reply, 411, "length_required");
    if (len > SINGLE_MAX) return fail(reply, 413, "too_large");
    if (!(await hasRoom(len))) return fail(reply, 507, "storage_full");
    if (!(await spendDaily(req.auth.sub, len))) return fail(reply, 429, "daily_limit");
    const tmp = path.join(storage.tempDir, randomId());
    const size = await receive(req.body, tmp, len);
    if (size !== len) {
      await fsp.unlink(tmp).catch(() => {});
      return fail(reply, 400, "broken_upload");
    }
    const fileId = await saveAttachment(tmp, size, authHash, clampDownloads(req.headers["x-max-downloads"]));
    return { success: true, fileId };
  });

  app.put("/api/attachments/uploads/:id/:index", { preHandler: requireAuth, config: perMinute(600) }, async (req, reply) => {
    const u = ownUpload(req, reply);
    if (!u) return reply;
    const index = Number.parseInt(String(req.params.index), 10);
    if (!(index >= 0 && index < u.parts)) return fail(reply, 400, "bad_part");
    const expected = index === u.parts - 1 ? u.total - index * CHUNK : CHUNK;
    const len = declaredLength(req);
    if (len && len !== expected) return fail(reply, 400, "bad_part_size");
    const tmp = partPath(req.params.id, index) + ".tmp";
    await fsp.unlink(tmp).catch(() => {});
    const size = await receive(req.body, tmp, expected);
    if (size !== expected) {
      await fsp.unlink(tmp).catch(() => {});
      return fail(reply, 400, "bad_part_size");
    }
    await fsp.rename(tmp, partPath(req.params.id, index));
    return { success: true };
  });

  app.put("/api/avatar", { preHandler: requireAuth, config: perMinute(20) }, async (req, reply) => {
    const name = userAvatarName(req.auth.sub);
    const refused = await storeAvatar(req, reply, `avatars/${name}`);
    if (refused) return refused;
    return { success: true, url: avatarUrl("avatars", name) };
  });

  app.post("/api/group-avatars", { preHandler: requireAuth, config: perMinute(20) }, async (req, reply) => {
    const name = randomId() + ".bin";
    const refused = await storeAvatar(req, reply, `group-avatars/${name}`);
    if (refused) return refused;
    return { success: true, url: avatarUrl("group-avatars", name) };
  });
}

function jsonRoutes(app) {
  app.post("/api/attachments/uploads", { preHandler: requireAuth, config: perMinute(60) }, async (req, reply) => {
    const { total, parts, authHash, maxDownloads } = req.body || {};
    if (!Number.isSafeInteger(total) || total <= 0) return fail(reply, 400, "bad_request");
    if (total > CHUNKED_MAX) return fail(reply, 413, "too_large");
    if (parts !== Math.ceil(total / CHUNK)) return fail(reply, 400, "bad_parts");
    if (typeof authHash !== "string" || !HEX64.test(authHash)) return fail(reply, 400, "bad_request");
    let mine = 0;
    for (const u of uploads.values()) if (u.owner === req.auth.sub) mine++;
    if (mine >= UPLOADS_PER_ACCOUNT) return fail(reply, 429, "too_many_uploads");
    if (!(await hasRoom(total))) return fail(reply, 507, "storage_full");
    if (!(await spendDaily(req.auth.sub, total))) return fail(reply, 429, "daily_limit");
    await fsp.mkdir(storage.partialDir, { recursive: true, mode: 0o750 });
    const uploadId = randomId();
    uploads.set(uploadId, {
      owner: req.auth.sub,
      total,
      parts,
      authHash,
      downloads: clampDownloads(maxDownloads),
      touched: Date.now(),
    });
    return { success: true, uploadId, chunkSize: CHUNK };
  });

  app.post("/api/attachments/uploads/:id/finish", { preHandler: requireAuth, config: perMinute(60) }, async (req, reply) => {
    const u = ownUpload(req, reply);
    if (!u) return reply;
    const id = req.params.id;
    let sum = 0;
    for (let i = 0; i < u.parts; i++) {
      const st = await fsp.stat(partPath(id, i)).catch(() => null);
      if (!st) return fail(reply, 400, "missing_part");
      sum += st.size;
    }
    if (sum !== u.total) return fail(reply, 400, "bad_parts");
    const joined = path.join(storage.tempDir, randomId());
    await fsp.mkdir(storage.tempDir, { recursive: true, mode: 0o750 });
    const out = fs.createWriteStream(joined, { flags: "wx", mode: 0o640 });
    try {
      for (let i = 0; i < u.parts; i++) {
        await pipeline(fs.createReadStream(partPath(id, i)), out, { end: i === u.parts - 1 });
      }
    } catch (e) {
      out.destroy();
      await fsp.unlink(joined).catch(() => {});
      throw e;
    }
    const fileId = await saveAttachment(joined, u.total, u.authHash, u.downloads);
    await dropUpload(id);
    return { success: true, fileId };
  });

  app.delete("/api/attachments/uploads/:id", { preHandler: requireAuth, config: perMinute(120) }, async (req, reply) => {
    const u = ownUpload(req, reply);
    if (!u) return reply;
    await dropUpload(req.params.id);
    return { success: true };
  });

  app.get("/api/attachments/:id", { preHandler: requireAuth, config: perMinute(600) }, async (req, reply) => {
    const row = await attachmentFor(req, reply);
    if (!row) return reply;
    const size = Number(row.size);
    let from = 0;
    let to = size - 1;
    let partial = false;
    const range = String(req.headers.range || "").trim();
    const m = range.match(/^bytes=(\d+)-(\d*)$/);
    if (m) {
      from = Number(m[1]);
      if (m[2] !== "") to = Math.min(Number(m[2]), size - 1);
      if (from >= size || from > to) return reply.code(416).header("content-range", `bytes */${size}`).send();
      partial = true;
    }
    const stream = await storage.backend(row.backend).read(`att/${row.id}`, from, to);
    if (!stream) {
      await db.query("DELETE FROM files WHERE id=$1", [row.id]);
      return fail(reply, 404, "gone");
    }
    const keep = req.headers["x-download-ack"] === "1";
    if (!partial && !keep) {
      reply.raw.once("finish", () => consume(row.id, null).catch(() => {}));
    }
    reply
      .header("content-type", "application/octet-stream")
      .header("accept-ranges", "bytes")
      .header("cache-control", "no-store")
      .header("content-length", String(to - from + 1));
    if (partial) reply.code(206).header("content-range", `bytes ${from}-${to}/${size}`);
    return reply.send(stream);
  });

  app.post("/api/attachments/:id/ack", { preHandler: requireAuth, config: perMinute(600) }, async (req, reply) => {
    const id = String(req.params.id || "");
    const given = String(req.headers["x-file-auth"] || "");
    if (!FILE_ID.test(id) || !HEX64.test(given)) return fail(reply, 400, "bad_request");
    const { rows } = await db.query("SELECT auth_hash FROM files WHERE id=$1", [id]);
    if (!rows.length) return { success: true };
    if (!sameHex(rows[0].auth_hash, given)) return fail(reply, 403, "forbidden");
    await consume(id, sha256Hex(`${id}|${req.auth.sub}`));
    return { success: true };
  });

  app.get("/api/avatars/:name", { config: perMinute(600) }, (req, reply) => sendAvatar(req, reply, "avatars"));
  app.get("/api/group-avatars/:name", { config: perMinute(600) }, (req, reply) => sendAvatar(req, reply, "group-avatars"));

  app.get("/api/files/limits", { preHandler: requireAuth }, async () => ({
    single: SINGLE_MAX,
    chunk: CHUNK,
    max: CHUNKED_MAX,
    full: !(await hasRoom(CHUNK)),
  }));
}

async function fileRoutes(app) {
  app.setErrorHandler((err, req, reply) => {
    if (err instanceof FileError) return fail(reply, err.status, err.code);
    const status = Number(err.statusCode) || 500;
    if (status === 429) return reply.code(429).send({ success: false, error: "rate_limited" });
    if (status < 500) return reply.code(status).send({ success: false, error: "bad_request" });
    console.error("[FILES]", req.method, scrubLog(err.message));
    return reply.code(500).send({ success: false, error: "server_error" });
  });
  await app.register(async (bin) => binaryRoutes(bin));
  await app.register(async (json) => jsonRoutes(json));
}

module.exports = {
  fileRoutes,
  cleanupFiles,
  removeUserAvatar,
  removeGroupAvatar,
  OWN_AVATAR_RE,
  OWN_GROUP_AVATAR_RE,
};
