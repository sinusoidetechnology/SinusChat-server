// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

const { db } = require("./db");
const { scrubLog } = require("./log");

async function dropBlocks() {
  try {
    const { rowCount } = await db.query("DELETE FROM blocked_users");
    if (rowCount) console.log("[BLOCKS] usunięto blokady z serwera:", rowCount);
  } catch (e) {
    console.error("[BLOCKS] usuwanie blokad nieudane:", scrubLog(e.message));
  }
}

module.exports = { dropBlocks };
