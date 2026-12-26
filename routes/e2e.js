/**
 * End-to-end encrypted messages. The server stores public keys and ciphertext envelopes only.
 * Private keys are generated and kept in the user's browser (static/js/e2e.js); the server never
 * receives them. Messages are encrypted to the recipient's public key before they are sent.
 *
 *   PUT    /api/e2e/public-key              register or replace your ECDH P-256 public key (JWK)
 *   GET    /api/e2e/users/:username/public-key
 *   POST   /api/e2e/messages                { recipient, ciphertext, iv } - sent as you
 *   GET    /api/e2e/messages?box=inbox|sent
 *   DELETE /api/e2e/messages/:id            removes the envelope for both sender and recipient
 */

const express = require('express');
const { db } = require('../config/database');
const { authenticate } = require('../utils/auth');

const router = express.Router();
const MAX_CIPHERTEXT = 20000;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const B64URL = /^[A-Za-z0-9_-]{1,200}$/;

/** A public ECDH P-256 key in JWK form. The private part (d) is refused. */
function validPublicJwk(jwk) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return false;
  if (jwk.d !== undefined) return false;
  return jwk.kty === 'EC' && jwk.crv === 'P-256' &&
    typeof jwk.x === 'string' && B64URL.test(jwk.x) &&
    typeof jwk.y === 'string' && B64URL.test(jwk.y);
}

async function userIdFor(username) {
  const row = (await db.query('SELECT id FROM users WHERE username = $1', [username])).rows[0];
  return row ? row.id : null;
}

router.put('/public-key', authenticate, async (req, res) => {
  const publicKey = (req.body || {}).publicKey;
  if (!validPublicJwk(publicKey)) {
    return res.status(400).json({ error: 'publicKey must be a P-256 public key in JWK form (kty EC, crv P-256, x and y, no d)' });
  }
  const clean = { kty: 'EC', crv: 'P-256', x: publicKey.x, y: publicKey.y };
  try {
    await db.query(
      `INSERT INTO e2e_public_keys (user_id, public_key, updated_at) VALUES ($1, $2, NOW())
       ON CONFLICT (user_id) DO UPDATE SET public_key = EXCLUDED.public_key, updated_at = NOW()`,
      [req.user.userId, JSON.stringify(clean)]
    );
    return res.status(200).json({ publicKey: clean });
  } catch (err) {
    console.error('Failed to store public key:', err);
    return res.status(500).json({ error: 'Failed to store public key' });
  }
});

router.get('/users/:username/public-key', authenticate, async (req, res) => {
  try {
    const row = (await db.query(
      `SELECT k.public_key FROM e2e_public_keys k JOIN users u ON u.id = k.user_id WHERE u.username = $1`,
      [req.params.username]
    )).rows[0];
    if (!row) return res.status(404).json({ error: 'No public key for that user' });
    return res.status(200).json({ publicKey: row.public_key });
  } catch (err) {
    console.error('Failed to load public key:', err);
    return res.status(500).json({ error: 'Failed to load public key' });
  }
});

router.post('/messages', authenticate, async (req, res) => {
  const { recipient, ciphertext, iv } = req.body || {};
  if (typeof recipient !== 'string' || recipient.length === 0) {
    return res.status(400).json({ error: 'recipient is required' });
  }
  if (typeof ciphertext !== 'string' || ciphertext.length === 0 || ciphertext.length > MAX_CIPHERTEXT || !B64.test(ciphertext)) {
    return res.status(400).json({ error: `ciphertext must be base64, at most ${MAX_CIPHERTEXT} characters` });
  }
  // AES-GCM uses a 96-bit IV: 12 bytes, which is 16 base64 characters
  if (typeof iv !== 'string' || iv.length !== 16 || !B64.test(iv)) {
    return res.status(400).json({ error: 'iv must be 12 bytes, base64 encoded' });
  }
  try {
    const sender = (await db.query('SELECT public_key FROM e2e_public_keys WHERE user_id = $1', [req.user.userId])).rows[0];
    if (!sender) return res.status(409).json({ error: 'Register a public key before sending encrypted messages' });
    const recipientId = await userIdFor(recipient);
    if (!recipientId) return res.status(404).json({ error: 'Recipient not found' });
    if (recipientId === req.user.userId) return res.status(400).json({ error: 'You cannot send a message to yourself' });
    const recipientKey = await db.query('SELECT 1 FROM e2e_public_keys WHERE user_id = $1', [recipientId]);
    if (recipientKey.rows.length === 0) return res.status(409).json({ error: 'The recipient has no encryption key yet' });

    const result = await db.query(
      `INSERT INTO e2e_messages (sender_id, recipient_id, sender_public_key, ciphertext, iv)
       VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
      [req.user.userId, recipientId, JSON.stringify(sender.public_key), ciphertext, iv]
    );
    return res.status(201).json({ id: result.rows[0].id, createdAt: result.rows[0].created_at });
  } catch (err) {
    console.error('Failed to store message:', err);
    return res.status(500).json({ error: 'Failed to send message' });
  }
});

router.get('/messages', authenticate, async (req, res) => {
  const box = req.query.box === 'sent' ? 'sent' : 'inbox';
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 100);
  const column = box === 'sent' ? 'm.sender_id' : 'm.recipient_id';
  try {
    const rows = (await db.query(
      `SELECT m.id, s.username AS sender, r.username AS recipient, m.sender_public_key,
              m.ciphertext, m.iv, m.created_at
       FROM e2e_messages m
       JOIN users s ON s.id = m.sender_id
       JOIN users r ON r.id = m.recipient_id
       WHERE ${column} = $1
       ORDER BY m.created_at DESC, m.id DESC
       LIMIT $2`,
      [req.user.userId, limit]
    )).rows;
    return res.status(200).json({ box, messages: rows.map((r) => ({
      id: r.id,
      sender: r.sender,
      recipient: r.recipient,
      senderPublicKey: r.sender_public_key,
      ciphertext: r.ciphertext,
      iv: r.iv,
      createdAt: r.created_at
    })) });
  } catch (err) {
    console.error('Failed to list messages:', err);
    return res.status(500).json({ error: 'Failed to list messages' });
  }
});

router.delete('/messages/:id', authenticate, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid message id' });
  try {
    const result = await db.query(
      'DELETE FROM e2e_messages WHERE id = $1 AND (sender_id = $2 OR recipient_id = $2) RETURNING id',
      [id, req.user.userId]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: 'Message not found' });
    return res.status(200).json({ deleted: true });
  } catch (err) {
    console.error('Failed to delete message:', err);
    return res.status(500).json({ error: 'Failed to delete message' });
  }
});

module.exports = router;
