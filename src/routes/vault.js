// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

const { sha256Hex } = require("../crypto");
const { db } = require("../db");
const { b64ok, DAY_MS, perMinute, perHour } = require("../common");

const BLOCK = 4096;
const MAX_BYTES = 256 * 1024;
const AUTH_BYTES = 32;

function month() {
  const now = new Date();
  return Math.floor(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1) / DAY_MS);
}

function vaultId(auth) {
  if (!b64ok(auth, 64)) return null;
  const raw = Buffer.from(auth, "base64");
  return raw.length === AUTH_BYTES ? sha256Hex(raw) : null;
}

function vaultRoutes(app) {
  app.post("/api/vault/get", { config: perMinute(10) }, async (req, reply) => {
    const id = vaultId(req.body?.auth);
    if (!id) return reply.code(400).send({ error: "Brak danych" });
    const { rows } = await db.query("SELECT blob FROM group_vaults WHERE id=$1", [id]);
    if (!rows.length) return { blob: null };
    await db.query("UPDATE group_vaults SET updated_day=$2 WHERE id=$1 AND updated_day<>$2", [id, month()]).catch(() => {});
    return { blob: rows[0].blob.toString("base64") };
  });

  app.post("/api/vault/put", { config: perHour(60) }, async (req, reply) => {
    const id = vaultId(req.body?.auth);
    const blob = req.body?.blob;
    if (!id || !b64ok(blob, Math.ceil(MAX_BYTES / 3) * 4)) return reply.code(400).send({ error: "Brak danych" });
    const raw = Buffer.from(blob, "base64");
    if (!raw.length || raw.length % BLOCK !== 0 || raw.length > MAX_BYTES) return reply.code(400).send({ error: "Zły rozmiar" });
    await db.query(
      `INSERT INTO group_vaults(id, blob, updated_day) VALUES($1,$2,$3)
       ON CONFLICT(id) DO UPDATE SET blob=EXCLUDED.blob, updated_day=EXCLUDED.updated_day`,
      [id, raw, month()],
    );
    return { ok: true };
  });

  app.post("/api/vault/delete", { config: perHour(20) }, async (req, reply) => {
    const id = vaultId(req.body?.auth);
    if (!id) return reply.code(400).send({ error: "Brak danych" });
    await db.query("DELETE FROM group_vaults WHERE id=$1", [id]);
    return { ok: true };
  });
}

async function purgeIdleVaults(idleDays) {
  await db.query("DELETE FROM group_vaults WHERE updated_day < $1", [month() - idleDays]).catch(() => {});
}

module.exports = { vaultRoutes, purgeIdleVaults };
