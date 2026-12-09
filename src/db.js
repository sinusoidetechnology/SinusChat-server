// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

"use strict";

const pg = require("pg");

const { DB_URL } = require("./config");
const { scrubLog } = require("./log");

const db = new pg.Pool({
  connectionString: DB_URL,
  max: 20,
  connectionTimeoutMillis: 10_000,
  idleTimeoutMillis: 30_000,
  statement_timeout: 60_000,
  idle_in_transaction_session_timeout: 60_000,
});
db.on("error", (err) => console.error("[DB]", scrubLog(err.message)));

async function ensureSchema() {
  const stmts = [
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS chat_privacy_mode boolean DEFAULT false`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS activity_hidden   boolean DEFAULT false`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS email_block       boolean DEFAULT false`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS block_new         boolean DEFAULT false`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS ntfy_topic        varchar(64)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS push_mode         varchar(8) DEFAULT 'ntfy'`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS fcm_token         text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS webpush_endpoint  text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS webpush_p256dh    text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS webpush_auth      text`,
    `CREATE TABLE IF NOT EXISTS server_keys (name varchar(64) PRIMARY KEY, value text NOT NULL)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS active_device_id  varchar(128)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS call_e2e          boolean DEFAULT false`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS call_sealed       boolean DEFAULT false`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS kem_public_key    text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS kem_sig           text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS kem_pq_sig        text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS dsa_public_key    text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS dsa_sig           text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS dsa_bind          text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS last_heartbeat_ms bigint DEFAULT 0`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS last_seen_ms      bigint DEFAULT 0`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS deletion_scheduled_at bigint`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS auto_delete_after_sec bigint DEFAULT 0`,
    `ALTER TABLE conversation_participants ADD COLUMN IF NOT EXISTS is_admin boolean DEFAULT false`,
    `UPDATE conversation_participants cp SET is_admin = true
       FROM groups g
      WHERE g.id = cp.conversation_id
        AND cp.user_hash = g.created_by
        AND cp.is_admin IS NOT TRUE`,
    `ALTER TABLE groups ADD COLUMN IF NOT EXISTS perms jsonb DEFAULT '{}'::jsonb`,
    `ALTER TABLE groups ADD COLUMN IF NOT EXISTS avatar_url text`,
    `ALTER TABLE conversations ADD COLUMN IF NOT EXISTS disappearing_ttl_ms  bigint DEFAULT 0`,
    `ALTER TABLE conversations ADD COLUMN IF NOT EXISTS disappearing_trigger varchar(16) DEFAULT 'read'`,
    `CREATE INDEX IF NOT EXISTS idx_messages_undelivered
       ON messages (created_at) WHERE delivered_at IS NULL`,
    `DROP INDEX IF EXISTS idx_messages_delivered`,
    `DROP INDEX IF EXISTS idx_groups_id`,
    `CREATE INDEX IF NOT EXISTS idx_messages_delivered_at
       ON messages (delivered_at) WHERE delivered_at IS NOT NULL`,
    `CREATE INDEX IF NOT EXISTS idx_messages_recipient_conversation
       ON messages (recipient_hash, conversation_id, created_at)`,
    `CREATE INDEX IF NOT EXISTS idx_blocked_users_blocked ON blocked_users (blocked_hash)`,
    `CREATE TABLE IF NOT EXISTS bug_reports (
       id           bigserial PRIMARY KEY,
       user_hash    varchar(64),
       email        varchar(254),
       name         varchar(100),
       topic        varchar(16)  NOT NULL DEFAULT 'other',
       description  text         NOT NULL,
       app_version  varchar(40),
       device       varchar(120),
       android      varchar(20),
       diagnostics  text,
       status       varchar(16)  NOT NULL DEFAULT 'pending',
       reply        text,
       replied_at   bigint,
       created_at   bigint       NOT NULL,
       updated_at   bigint
     )`,
    `CREATE INDEX IF NOT EXISTS idx_bug_reports_user    ON bug_reports (user_hash, created_at DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_bug_reports_created ON bug_reports (created_at DESC)`,
    `ALTER TABLE bug_reports ALTER COLUMN status SET DEFAULT 'pending'`,
    `UPDATE bug_reports SET status = 'pending'   WHERE status IN ('new', 'in_progress')`,
    `UPDATE bug_reports SET status = 'confirmed' WHERE status = 'resolved'`,
    `ALTER TABLE bug_reports ADD COLUMN IF NOT EXISTS decided_at bigint`,
    `ALTER TABLE bug_reports ADD COLUMN IF NOT EXISTS platform varchar(24)`,
    `CREATE TABLE IF NOT EXISTS contact_invites (
       code        varchar(48) PRIMARY KEY,
       owner_hash  varchar(64) NOT NULL,
       kind        varchar(8)  NOT NULL,
       created_at  bigint      NOT NULL,
       expires_at  bigint,
       used_at     bigint,
       used_by     varchar(64),
       revoked     boolean     NOT NULL DEFAULT false,
       use_count   integer     NOT NULL DEFAULT 0
     )`,
    `CREATE INDEX IF NOT EXISTS idx_contact_invites_owner ON contact_invites (owner_hash, kind)`,
    `ALTER TABLE contact_invites ALTER COLUMN code TYPE varchar(80)`,
    `ALTER TABLE contact_invites ALTER COLUMN owner_hash DROP NOT NULL`,
    `ALTER TABLE contact_invites ADD COLUMN IF NOT EXISTS owner_enc text`,
    `ALTER TABLE contact_invites ADD COLUMN IF NOT EXISTS owner_tag char(64)`,
    `CREATE INDEX IF NOT EXISTS idx_contact_invites_tag ON contact_invites (owner_tag, kind)`,
    `ALTER TABLE groups ADD COLUMN IF NOT EXISTS kind              varchar(16)`,
    `ALTER TABLE groups ADD COLUMN IF NOT EXISTS invite_code       varchar(48)`,
    `ALTER TABLE groups ADD COLUMN IF NOT EXISTS invite_created_at bigint`,
    `CREATE UNIQUE INDEX IF NOT EXISTS idx_groups_invite_code ON groups (invite_code) WHERE invite_code IS NOT NULL`,
    `CREATE TABLE IF NOT EXISTS group_bans (
       group_id    varchar(64) NOT NULL,
       user_hash   varchar(64) NOT NULL,
       created_at  bigint      NOT NULL,
       PRIMARY KEY (group_id, user_hash)
     )`,
    `CREATE TABLE IF NOT EXISTS signal_keys (
       user_hash          varchar(64) PRIMARY KEY,
       identity_key       text    NOT NULL,
       registration_id    integer NOT NULL,
       signed_prekey_id   integer NOT NULL,
       signed_prekey      text    NOT NULL,
       signed_prekey_sig  text    NOT NULL,
       kyber_prekey_id    integer NOT NULL,
       kyber_prekey       text    NOT NULL,
       kyber_prekey_sig   text    NOT NULL,
       updated_at         bigint  NOT NULL
     )`,
    `CREATE TABLE IF NOT EXISTS signal_prekeys (
       user_hash  varchar(64) NOT NULL,
       key_id     integer     NOT NULL,
       pub        text        NOT NULL,
       PRIMARY KEY (user_hash, key_id)
     )`,
    `ALTER TABLE groups ALTER COLUMN name TYPE text`,
    `ALTER TABLE groups ALTER COLUMN description TYPE text`,
    `ALTER TABLE users ALTER COLUMN display_name TYPE text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS ua_hash text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_key_wrap text`,
    `ALTER TABLE messages ALTER COLUMN sender_hash DROP NOT NULL`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS last_active_day integer`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS account_kind varchar(8) DEFAULT 'email'`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS login_key text`,
    `DELETE FROM conversation_meta WHERE conversation_id NOT LIKE 'g!_%' ESCAPE '!'`,
    `ALTER TABLE groups ADD COLUMN IF NOT EXISTS last_active_day integer`,
    `UPDATE groups g SET last_active_day = COALESCE(
       (SELECT (NULLIF(MAX(cm.last_message_at), 0) / 86400000)::integer FROM conversation_meta cm WHERE cm.conversation_id = g.id),
       ((extract(epoch from now()) * 1000)::bigint / 86400000)::integer)
     WHERE g.last_active_day IS NULL`,
    `DELETE FROM conversation_meta`,
    `DELETE FROM conversation_participants WHERE conversation_id NOT LIKE 'g!_%' ESCAPE '!'`,
    `DELETE FROM conversations WHERE id NOT LIKE 'g!_%' ESCAPE '!'`,
    `UPDATE users SET last_active_day = (GREATEST(COALESCE(last_seen_ms,0), COALESCE(last_heartbeat_ms,0)) / 86400000)::integer
      WHERE last_active_day IS NULL AND GREATEST(COALESCE(last_seen_ms,0), COALESCE(last_heartbeat_ms,0)) > 0`,
    `UPDATE users SET last_active_day = ((extract(epoch from now()) * 1000)::bigint / 86400000)::integer
      WHERE last_active_day IS NULL`,
    `UPDATE users SET last_heartbeat_ms = 0, last_seen_ms = 0
      WHERE COALESCE(last_heartbeat_ms,0) <> 0 OR COALESCE(last_seen_ms,0) <> 0`,
    `CREATE TABLE IF NOT EXISTS server_flags (name varchar(64) PRIMARY KEY)`,
    `ALTER TABLE blocked_users ALTER COLUMN blocked_at DROP DEFAULT`,
    `UPDATE blocked_users SET blocked_at = NULL WHERE blocked_at IS NOT NULL`,
    `CREATE TABLE IF NOT EXISTS files (
       id             varchar(32) PRIMARY KEY,
       backend        varchar(8)  NOT NULL,
       size           bigint      NOT NULL,
       auth_hash      char(64)    NOT NULL,
       downloads_left integer     NOT NULL,
       acked          text[]      NOT NULL DEFAULT '{}',
       created_at     bigint      NOT NULL
     )`,
    `CREATE INDEX IF NOT EXISTS files_created_idx ON files(created_at)`,
    `CREATE TABLE IF NOT EXISTS account_moves (
       old_hash char(64) PRIMARY KEY,
       new_hash char(64) NOT NULL,
       moved_at bigint   NOT NULL
     )`,
    `CREATE INDEX IF NOT EXISTS account_moves_new_idx ON account_moves(new_hash)`,
    `CREATE TABLE IF NOT EXISTS file_quota (
       tag   char(32) NOT NULL,
       day   integer  NOT NULL,
       bytes bigint   NOT NULL,
       PRIMARY KEY (tag, day)
     )`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS token_gen varchar(32)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_color_enc text`,
    `UPDATE contact_invites SET used_by=NULL, used_at=CASE WHEN used_at IS NULL THEN NULL ELSE 1 END, use_count=0, created_at=0
      WHERE used_by IS NOT NULL OR use_count <> 0 OR created_at <> 0`,
    `UPDATE contact_invites SET expires_at = CEIL(expires_at / 86400000.0)::bigint * 86400000
      WHERE expires_at IS NOT NULL AND expires_at % 86400000 <> 0`,
    `UPDATE signal_keys SET updated_at=0 WHERE updated_at <> 0`,
    `UPDATE users SET last_active_day = (EXTRACT(epoch FROM date_trunc('month', to_timestamp(last_active_day::bigint * 86400) AT TIME ZONE 'UTC')) / 86400)::integer
      WHERE last_active_day IS NOT NULL AND last_active_day <> (EXTRACT(epoch FROM date_trunc('month', to_timestamp(last_active_day::bigint * 86400) AT TIME ZONE 'UTC')) / 86400)::integer`,
  `CREATE TABLE IF NOT EXISTS g2_groups (
     id              varchar(40) PRIMARY KEY,
     kind            varchar(16) NOT NULL,
     perms           jsonb       NOT NULL,
     seq             integer     NOT NULL DEFAULT 0,
     member_count    integer     NOT NULL DEFAULT 0,
     last_active_day integer
   )`,
  `CREATE TABLE IF NOT EXISTS g2_members (
     group_id   varchar(40) NOT NULL,
     member_id  char(64)    NOT NULL,
     member_key varchar(64) NOT NULL,
     role       smallint    NOT NULL DEFAULT 0,
     PRIMARY KEY (group_id, member_id)
   )`,
  `CREATE TABLE IF NOT EXISTS g2_bans (
     group_id  varchar(40) NOT NULL,
     member_id char(64)    NOT NULL,
     PRIMARY KEY (group_id, member_id)
   )`,
  `CREATE TABLE IF NOT EXISTS g2_invites (
     group_id    varchar(40) NOT NULL,
     secret_hash char(64)    NOT NULL,
     once        boolean     NOT NULL DEFAULT false,
     PRIMARY KEY (group_id, secret_hash)
   )`,
  `CREATE TABLE IF NOT EXISTS g2_log (
     group_id varchar(40) NOT NULL,
     seq      integer     NOT NULL,
     author   char(64)    NOT NULL,
     op       text        NOT NULL,
     enc      bytea,
     sig      varchar(100) NOT NULL,
     PRIMARY KEY (group_id, seq)
   )`,
    `ALTER TABLE g2_members ALTER COLUMN member_key TYPE text`,
    `ALTER TABLE g2_log ALTER COLUMN sig TYPE text`,
    `DELETE FROM g2_log WHERE group_id IN (SELECT group_id FROM g2_members WHERE position('.' in member_key) = 0)`,
    `DELETE FROM g2_invites WHERE group_id IN (SELECT group_id FROM g2_members WHERE position('.' in member_key) = 0)`,
    `DELETE FROM g2_bans WHERE group_id IN (SELECT group_id FROM g2_members WHERE position('.' in member_key) = 0)`,
    `DELETE FROM g2_groups WHERE id IN (SELECT group_id FROM g2_members WHERE position('.' in member_key) = 0)`,
    `DELETE FROM g2_members WHERE group_id IN (SELECT group_id FROM g2_members WHERE position('.' in member_key) = 0)`,
    `CREATE TABLE IF NOT EXISTS group_vaults (
       id          char(64) PRIMARY KEY,
       blob        bytea    NOT NULL,
       updated_day integer  NOT NULL
     )`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS login_pq_key text`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS login_lock varchar(64)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS login_lock_days smallint`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS login_request_at bigint`,
    `UPDATE users SET key_updated_at = 0, avatar_updated_at = 0
      WHERE COALESCE(key_updated_at,0) <> 0 OR COALESCE(avatar_updated_at,0) <> 0`,
    `ALTER TABLE users ALTER COLUMN created_at SET DEFAULT 0`,
    `UPDATE users SET created_at = 0 WHERE created_at IS DISTINCT FROM 0`,
    `UPDATE groups SET created_at = 0 WHERE created_at IS DISTINCT FROM 0`,
    `UPDATE group_bans SET created_at = 0 WHERE created_at <> 0`,
    `ALTER TABLE conversation_participants ALTER COLUMN joined_at DROP DEFAULT`,
    `UPDATE conversation_participants SET joined_at = NULL WHERE joined_at IS NOT NULL`,
    `ALTER TABLE conversations ALTER COLUMN created_at DROP DEFAULT`,
    `UPDATE conversations SET created_at = NULL WHERE created_at IS NOT NULL`,
  ];
  let failed = 0;
  for (const sql of stmts) {
    try {
      await db.query(sql);
    } catch (e) {
      failed++;
      console.error("[SCHEMA] BŁĄD:", scrubLog(e.message), "← przy:", sql.replace(/\s+/g, " ").slice(0, 90));
    }
  }
  if (failed > 0) {
    console.error(
      `[SCHEMA] ${failed} zmian(y) schematu NIE weszło. Najczęściej: użytkownik bazy ` +
        "z DATABASE_URL nie jest właścicielem tabel. Uruchom migracja_sinuschat.sql jako postgres.",
    );
  } else {
    console.log("[SCHEMA] schemat aktualny");
  }
}

async function dropOldGroups() {
  try {
    const { rows } = await db.query("SELECT 1 FROM server_flags WHERE name='groups_v1_dropped'");
    if (rows.length) return;
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query("DELETE FROM messages WHERE left(conversation_id, 2) = 'g_'");
      await client.query("DELETE FROM conversation_participants WHERE left(conversation_id, 2) = 'g_'");
      await client.query("DELETE FROM conversation_meta WHERE left(conversation_id, 2) = 'g_'");
      await client.query("DELETE FROM conversations WHERE left(id, 2) = 'g_'");
      await client.query("DELETE FROM group_bans");
      const { rowCount } = await client.query("DELETE FROM groups");
      await client.query("INSERT INTO server_flags(name) VALUES('groups_v1_dropped') ON CONFLICT DO NOTHING");
      await client.query("COMMIT");
      console.log("[GROUPS] usunięto stare grupy:", rowCount);
    } catch (e) {
      await client.query("ROLLBACK").catch(() => {});
      throw e;
    } finally {
      client.release();
    }
  } catch (e) {
    console.error("[GROUPS] usuwanie starych grup nieudane:", scrubLog(e.message));
  }
}

module.exports = { db, dropOldGroups, ensureSchema };
