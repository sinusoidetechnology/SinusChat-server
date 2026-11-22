// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

function requiredEnv(name) {
  const v = process.env[name];
  if (!v) {
    console.error(`[FATAL] Brak zmiennej środowiskowej ${name} — nie startuję.`);
    process.exit(1);
  }
  return v;
}

const PORT = process.env.PORT || 3000;
// Domyślnie tylko pętla zwrotna (nginx na tym samym hoście). W kontenerze Docker
// ustawiane na 0.0.0.0, a port publikowany jest wyłącznie na 127.0.0.1 hosta.
const HOST = process.env.HOST || "127.0.0.1";
const DB_URL = requiredEnv("DATABASE_URL");
const JWT_SECRET = requiredEnv("JWT_SECRET");
const TURN_SECRET = requiredEnv("TURN_SECRET");
const UPLOAD_TOKEN_SECRET = requiredEnv("UPLOAD_TOKEN_SECRET");
const NTFY_BASE = process.env.NTFY_URL || "https://ntfy.sh";
const TURN_HOST = process.env.TURN_HOST || "turn.sinusoide.pl";

const FCM_SERVICE_ACCOUNT_FILE = process.env.FCM_SERVICE_ACCOUNT_FILE || "";

const AUTH_PROOF_SECRET = process.env.AUTH_PROOF_SECRET || null;
const REQUIRE_AUTH_PROOF = process.env.REQUIRE_AUTH_PROOF !== "0";

// Klucz HMAC, którym zapisywane są blokady (blocked_users). Brak = blokady jawne w bazie.
// Raz ustawionego nie wolno zmieniać ani usuwać: serwer nie odczyta wtedy istniejących blokad.
const BLOCK_SECRET = process.env.BLOCK_SECRET || null;

const MIN_SECRET_CHARS = 32;
for (const [name, secret] of Object.entries({ JWT_SECRET, TURN_SECRET, UPLOAD_TOKEN_SECRET, AUTH_PROOF_SECRET, BLOCK_SECRET, RELAY_SECRET: process.env.RELAY_SECRET })) {
  if (secret && secret.length < MIN_SECRET_CHARS) {
    console.warn(`[UWAGA] ${name} ma mniej niż ${MIN_SECRET_CHARS} znaki: użyj losowej wartości, np. openssl rand -hex 32.`);
  }
}

if (!AUTH_PROOF_SECRET) {
  console.error("[UWAGA] Brak AUTH_PROOF_SECRET — rejestracja i logowanie są ZABLOKOWANE, dopóki go nie ustawisz.");
} else if (!REQUIRE_AUTH_PROOF) {
  console.warn("[UWAGA] REQUIRE_AUTH_PROOF=0 — rejestracja bez dowodu z kodu e-mail jest przyjmowana. " + "Ustaw 1 albo usuń zmienną.");
}

const GB = 1024 ** 3;
const FILES = {
  backend: (process.env.FILES_BACKEND || "disk").trim().toLowerCase(),
  dir: process.env.FILES_DIR || "/opt/sinuschat/uploads/files",
  publicUrl: (process.env.FILES_PUBLIC_URL || "https://api.sinusoide.pl").replace(/\/+$/, ""),
  maxBytes: Number(process.env.FILES_MAX_GB || 25) * GB,
  minFreeBytes: Number(process.env.FILES_MIN_FREE_GB || 10) * GB,
  s3: {
    endpoint: process.env.S3_ENDPOINT || "",
    region: process.env.S3_REGION || "us-east-1",
    bucket: process.env.S3_BUCKET || "",
    accessKey: process.env.S3_ACCESS_KEY || "",
    secretKey: process.env.S3_SECRET_KEY || "",
    pathStyle: process.env.S3_PATH_STYLE !== "0",
  },
};
if (!["disk", "s3"].includes(FILES.backend)) {
  console.error(`[FATAL] FILES_BACKEND musi być "disk" albo "s3", jest "${FILES.backend}" — nie startuję.`);
  process.exit(1);
}
if (FILES.s3.endpoint && !(FILES.s3.bucket && FILES.s3.accessKey && FILES.s3.secretKey)) {
  console.error("[FATAL] S3_ENDPOINT jest ustawiony, ale brakuje S3_BUCKET, S3_ACCESS_KEY albo S3_SECRET_KEY — nie startuję.");
  process.exit(1);
}
if (FILES.backend === "s3" && !FILES.s3.endpoint) {
  console.error("[FATAL] FILES_BACKEND=s3 wymaga S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY i S3_SECRET_KEY — nie startuję.");
  process.exit(1);
}
if (!(FILES.maxBytes > 0) || !(FILES.minFreeBytes >= 0)) {
  console.error("[FATAL] FILES_MAX_GB i FILES_MIN_FREE_GB muszą być liczbami — nie startuję.");
  process.exit(1);
}

const RELAY_SECRET = process.env.RELAY_SECRET || UPLOAD_TOKEN_SECRET;
if (!process.env.RELAY_SECRET) {
  console.warn("[UWAGA] Brak RELAY_SECRET — przekaźnik podpisuje adresy IP sekretem UPLOAD_TOKEN_SECRET.");
}

const RELAY_ORIGIN = (process.env.RELAY_ORIGIN || "https://sinusoide.pl/api/").replace(/\/*$/, "/");

const REPORTS_ADMIN_KEY = process.env.REPORTS_ADMIN_KEY || null;

const REPORTS_ADMIN_IPS = (process.env.REPORTS_ADMIN_IPS || "")
  .split(",")
  .map((x) => x.trim())
  .filter(Boolean);

if (!REPORTS_ADMIN_KEY || REPORTS_ADMIN_KEY.length < 24) {
  console.warn("[UWAGA] Brak REPORTS_ADMIN_KEY (min. 24 znaki) — panel zgłoszeń /api/reports-admin jest wyłączony. " + "Zgłoszenia z aplikacji i tak się zapisują.");
}

module.exports = {
  PORT,
  HOST,
  DB_URL,
  JWT_SECRET,
  TURN_SECRET,
  UPLOAD_TOKEN_SECRET,
  NTFY_BASE,
  TURN_HOST,
  FCM_SERVICE_ACCOUNT_FILE,
  AUTH_PROOF_SECRET,
  REQUIRE_AUTH_PROOF,
  BLOCK_SECRET,
  REPORTS_ADMIN_KEY,
  REPORTS_ADMIN_IPS,
  FILES,
  RELAY_ORIGIN,
  RELAY_SECRET,
};
