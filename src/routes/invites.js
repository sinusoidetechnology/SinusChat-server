// SinusChat — serwer. Copyright © 2026 Sinusoide Technology. SPDX-License-Identifier: AGPL-3.0-only

'use strict'

const crypto = require('crypto')
const { randomBase64Url } = require('../crypto')
const { db } = require('../db')
const {
  canonicalPair, DAY_MS, isBlockedBy, newChatsBlocked, perMinute, sendToUser
} = require('../common')
const { requireAuth } = require('./auth')

const INVITE_ONCE_TTL_MS = 7 * DAY_MS
const INVITE_MAX_ACTIVE_ONCE = 20
const INVITE_CODE_RE = /^inv_[A-Za-z0-9_-]{20,40}$/
const TAG_RE = /^[a-f0-9]{64}$/
const HIDDEN_PREFIX = 'h:'
const INVALID = { error: 'Nieprawidłowe zaproszenie', code: 'invite_invalid' }
const OWN = { error: 'To Twoje zaproszenie', code: 'invite_own' }
const DISABLED = { error: 'Zaproszenie zostało wyłączone', code: 'invite_revoked' }
const USED = { error: 'Zaproszenie zostało już wykorzystane', code: 'invite_used' }
const EXPIRED = { error: 'Zaproszenie wygasło', code: 'invite_expired' }
const OWNER_GONE = { error: 'Konto już nie istnieje', code: 'invite_owner_gone' }

function dayCeil(ms) {
  return Math.ceil(ms / DAY_MS) * DAY_MS
}

function newInviteCode() {
  return 'inv_' + randomBase64Url(16)
}

function storedKey(code) {
  return HIDDEN_PREFIX + crypto.createHash('sha256').update('SinusChat invite v1|' + code).digest('hex')
}

function ownerKey(code) {
  return crypto.createHash('sha256').update('SinusChat invite owner v1|' + code).digest()
}

function sealOwner(code, owner) {
  const iv = crypto.randomBytes(12)
  const c = crypto.createCipheriv('aes-256-gcm', ownerKey(code), iv)
  const enc = Buffer.concat([c.update(owner, 'utf8'), c.final()])
  return Buffer.concat([iv, c.getAuthTag(), enc]).toString('base64')
}

function openOwner(code, sealed) {
  try {
    const raw = Buffer.from(String(sealed || ''), 'base64')
    if (raw.length < 29) return null
    const d = crypto.createDecipheriv('aes-256-gcm', ownerKey(code), raw.subarray(0, 12))
    d.setAuthTag(raw.subarray(12, 28))
    return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8')
  } catch (_) {
    return null
  }
}

function cleanTag(tag) {
  return typeof tag === 'string' && TAG_RE.test(tag) ? tag : null
}

function inviteJson(code, row) {
  return {
    invite: {
      code, kind: row.kind,
      createdAt: 0,
      expiresAt: row.expires_at ? Number(row.expires_at) : null,
      useCount: 0
    }
  }
}

async function insertHidden(myHash, kind, tag, expiresAt) {
  const code = newInviteCode()
  const { rows } = await db.query(
    `INSERT INTO contact_invites (code, owner_hash, owner_enc, owner_tag, kind, created_at, expires_at)
     VALUES ($1, NULL, $2, $3, $4, 0, $5) RETURNING *`,
    [storedKey(code), sealOwner(code, myHash), tag, kind, expiresAt])
  return { code, row: rows[0] }
}

async function hideLegacy(row, code, tag) {
  await db.query(
    `UPDATE contact_invites SET code=$2, owner_enc=$3, owner_hash=NULL, owner_tag=COALESCE($4, owner_tag)
      WHERE code=$1`,
    [code, storedKey(code), sealOwner(code, row.owner_hash), tag]).catch(() => {})
}

async function multiInvite(myHash, reset, tag, knownCode) {
  if (!reset && typeof knownCode === 'string' && INVITE_CODE_RE.test(knownCode)) {
    const found = await findInvite(knownCode)
    if (found && found.kind === 'multi' && !found.revoked && found.owner === myHash) {
      if ((tag && found.row.owner_tag !== tag) || openOwner(knownCode, found.row.owner_enc) !== myHash) {
        await db.query('UPDATE contact_invites SET owner_tag=COALESCE($2, owner_tag), owner_enc=$3 WHERE code=$1',
          [found.row.code, tag, sealOwner(knownCode, myHash)]).catch(() => {})
      }
      return { code: knownCode, row: found.row }
    }
  }
  if (!reset) {
    const { rows } = await db.query(
      "SELECT * FROM contact_invites WHERE owner_hash=$1 AND kind='multi' AND revoked=false LIMIT 1", [myHash])
    if (rows.length && INVITE_CODE_RE.test(rows[0].code)) {
      const code = rows[0].code
      await hideLegacy(rows[0], code, tag)
      return { code, row: rows[0] }
    }
  }
  await db.query(
    "UPDATE contact_invites SET revoked=true WHERE owner_hash=$1 AND kind='multi' AND revoked=false", [myHash])
  if (tag) {
    await db.query(
      "UPDATE contact_invites SET revoked=true WHERE owner_tag=$1 AND kind='multi' AND revoked=false", [tag])
  }
  return insertHidden(myHash, 'multi', tag, null)
}

async function onceInvite(myHash, tag, now) {
  if (tag) {
    await db.query(
      `UPDATE contact_invites SET revoked=true
        WHERE code IN (SELECT code FROM contact_invites
          WHERE owner_tag=$1 AND kind='once' AND revoked=false AND used_at IS NULL AND expires_at > $2
          ORDER BY expires_at DESC, code OFFSET $3)`,
      [tag, now, INVITE_MAX_ACTIVE_ONCE - 1])
  }
  return insertHidden(myHash, 'once', tag, dayCeil(now + INVITE_ONCE_TTL_MS))
}

async function resolveOwner(hash) {
  if (!hash) return null
  const { rows } = await db.query('SELECT 1 FROM users WHERE email_hash=$1', [hash])
  if (rows.length) return hash
  const moved = await db.query('SELECT new_hash FROM account_moves WHERE old_hash=$1', [hash]).catch(() => ({ rows: [] }))
  return moved.rows[0]?.new_hash?.trim() || hash
}

async function findInvite(code) {
  if (!INVITE_CODE_RE.test(code)) return null
  const hidden = await db.query('SELECT * FROM contact_invites WHERE code=$1', [storedKey(code)])
  if (hidden.rows.length) {
    const row = hidden.rows[0]
    const owner = await resolveOwner(openOwner(code, row.owner_enc))
    if (!owner) return null
    return { row, owner, kind: row.kind, revoked: row.revoked, used_at: row.used_at, expires_at: row.expires_at }
  }
  const legacy = await db.query('SELECT * FROM contact_invites WHERE code=$1', [code])
  if (!legacy.rows.length) return null
  const row = legacy.rows[0]
  await hideLegacy(row, code, null)
  row.code = storedKey(code)
  const owner = await resolveOwner(row.owner_hash)
  return { row, owner, kind: row.kind, revoked: row.revoked, used_at: row.used_at, expires_at: row.expires_at }
}

async function inviteRefusal(invite, myHash) {
  if (!invite) return { status: 404, body: INVALID }
  if (invite.owner === myHash) return { status: 409, body: OWN }
  if (invite.revoked) return { status: 410, body: DISABLED }
  if (invite.kind === 'once') {
    if (invite.used_at) return { status: 410, body: USED }
    if (invite.expires_at && Number(invite.expires_at) < Date.now()) {
      return { status: 410, body: EXPIRED }
    }
  }
  if (await isBlockedBy(invite.owner, myHash)) return { status: 410, body: DISABLED }
  if (await newChatsBlocked(invite.owner)) return { status: 410, body: DISABLED }
  return null
}

async function claimInvite(invite, now) {
  if (invite.kind === 'multi') return true
  if (invite.kind !== 'once' || invite.used_at) return false
  const { rowCount } = await db.query(
    `UPDATE contact_invites SET used_at=1, used_by=NULL
      WHERE code=$1 AND used_at IS NULL AND revoked=false AND (expires_at IS NULL OR expires_at >= $2)`,
    [invite.row.code, now])
  return rowCount > 0
}

async function dropOrphan(invite) {
  await db.query('DELETE FROM contact_invites WHERE code=$1', [invite.row.code]).catch(() => {})
}

function inviteRoutes(app) {
  app.post('/api/invites', { preHandler: requireAuth, config: perMinute(30) }, async (req, reply) => {
    const myHash = req.auth.sub
    if (await newChatsBlocked(myHash)) {
      return reply.code(403).send({ error: 'Masz włączoną blokadę nowych rozmów', code: 'block_new' })
    }
    const now = Date.now()
    const tag = cleanTag(req.body?.tag)
    const made = req.body?.kind === 'multi'
      ? await multiInvite(myHash, req.body?.reset === true, tag, req.body?.code)
      : await onceInvite(myHash, tag, now)
    return inviteJson(made.code, made.row)
  })

  app.post('/api/invites/revoke', { preHandler: requireAuth, config: perMinute(30) }, async (req, reply) => {
    const tag = cleanTag(req.body?.tag)
    if (!tag) return reply.code(400).send({ error: 'Brak danych' })
    await db.query('UPDATE contact_invites SET revoked=true WHERE owner_tag=$1 AND revoked=false', [tag])
    await db.query('UPDATE contact_invites SET revoked=true WHERE owner_hash=$1 AND revoked=false', [req.auth.sub])
    return { ok: true }
  })

  app.post('/api/invites/preview', { preHandler: requireAuth, config: perMinute(30) }, async (req, reply) => {
    const invite = await findInvite(String(req.body?.code || ''))
    const refusal = await inviteRefusal(invite, req.auth.sub)
    if (refusal) return reply.code(refusal.status).send(refusal.body)

    const { rows } = await db.query(
      'SELECT email_hash, display_name, avatar_color, avatar_color_enc FROM users WHERE email_hash=$1', [invite.owner])
    if (!rows.length) {
      await dropOrphan(invite)
      return reply.code(410).send(OWNER_GONE)
    }
    const [owner] = rows
    return {
      ok: true,
      hash: owner.email_hash,
      displayName: owner.display_name,
      avatarColor: owner.avatar_color || null,
      avatarColorEnc: owner.avatar_color_enc || null
    }
  })

  app.post('/api/invites/redeem', { preHandler: requireAuth, config: perMinute(30) }, async (req, reply) => {
    const myHash = req.auth.sub
    const invite = await findInvite(String(req.body?.code || ''))
    const refusal = await inviteRefusal(invite, myHash)
    if (refusal) return reply.code(refusal.status).send(refusal.body)

    if (!(await claimInvite(invite, Date.now()))) return reply.code(410).send(USED)

    const { rows } = await db.query(
      'SELECT email_hash, display_name, avatar_url FROM users WHERE email_hash=$1', [invite.owner])
    if (!rows.length) {
      await dropOrphan(invite)
      return reply.code(410).send(OWNER_GONE)
    }
    const [owner] = rows

    const conversationId = canonicalPair(myHash, invite.owner)
    sendToUser(invite.owner, { type: 'invite_used', conversationId, byHash: myHash })

    return {
      ok: true, conversationId,
      hash: owner.email_hash,
      displayName: owner.display_name,
      avatarUrl: owner.avatar_url || null
    }
  })
}

module.exports = { inviteRoutes }
