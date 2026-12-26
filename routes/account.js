const express = require('express');
const { db } = require('../config/database');
const { authenticate, verifyPassword } = require('../utils/auth');
const { ENTITLED_STATUSES } = require('../utils/plans');
const { encrypt } = require('../utils/secretBox');
const { generateDidKeyPair, didDocument } = require('../utils/did');
const { buildPortableExport } = require('../utils/portability');
const { openPostRow } = require('../utils/postContent');

const router = express.Router();

// Every account route requires a live session
router.use(authenticate);

// GET /api/account/export - everything the service holds about the caller.
// Secrets (password hash, private key, MFA secret, recovery codes, sessions)
// are deliberately left out.
router.get('/export', async (req, res) => {
  const userId = req.user.userId;
  try {
    const profile = await db.query(
      `SELECT id, email, username, role, public_key, email_verified, mfa_enabled, created_at
       FROM users WHERE id = $1`,
      [userId]
    );
    if (profile.rows.length === 0) {
      return res.status(401).json({ error: 'User not found' });
    }

    const [posts, subscriptions, payments, cryptoPurchases] = await Promise.all([
      db.query(
        `SELECT content, content_encrypted, content_hash, is_public, tags, created_at
         FROM posts WHERE user_id = $1 ORDER BY created_at`,
        [userId]
      ),
      db.query(
        `SELECT plan, status, stripe_subscription_id, created_at, updated_at
         FROM subscriptions WHERE user_id = $1 ORDER BY created_at`,
        [userId]
      ),
      db.query(
        `SELECT amount, currency, status, created_at
         FROM payments WHERE user_id = $1 ORDER BY created_at`,
        [userId]
      ),
      db.query(
        `SELECT plan, status, amount_units, tx_hash, created_at, paid_at
         FROM crypto_intents WHERE user_id = $1 ORDER BY created_at`,
        [userId]
      )
    ]);

    res.set('Content-Disposition', 'attachment; filename="account-export.json"');
    return res.status(200).json({
      exportedAt: new Date().toISOString(),
      account: profile.rows[0],
      posts: posts.rows.map(openPostRow),
      subscriptions: subscriptions.rows,
      payments: payments.rows,
      cryptoPurchases: cryptoPurchases.rows
    });
  } catch (err) {
    console.error('Failed to export account:', err);
    return res.status(500).json({ error: 'Failed to export account' });
  }
});

// GET /api/account/export/portable - the caller's content and public identity in a
// versioned format that anyone can verify (see utils/portability.js). Unlike /export it
// omits billing and payment history. It does not create a DID: identity is null until one exists.
router.get('/export/portable', async (req, res) => {
  const userId = req.user.userId;
  try {
    const profile = await db.query(
      'SELECT username, email, email_verified, did, created_at FROM users WHERE id = $1',
      [userId]
    );
    if (profile.rows.length === 0) {
      return res.status(401).json({ error: 'User not found' });
    }
    const user = profile.rows[0];

    const posts = await db.query(
      `SELECT content, content_encrypted, cid, is_public, tags, created_at
       FROM posts WHERE user_id = $1 ORDER BY created_at, id`,
      [userId]
    );

    const exported = buildPortableExport({
      exportedAt: new Date().toISOString(),
      account: {
        username: user.username,
        email: user.email,
        emailVerified: Boolean(user.email_verified),
        createdAt: new Date(user.created_at).toISOString()
      },
      identity: user.did ? { did: user.did, didDocument: didDocument(user.did) } : null,
      posts: posts.rows.map(openPostRow)
    });

    res.set('Content-Disposition', 'attachment; filename="account-export-portable.json"');
    return res.status(200).json(exported);
  } catch (err) {
    console.error('Failed to export portable account:', err);
    return res.status(500).json({ error: 'Failed to export portable account' });
  }
});

// DELETE /api/account  body: { password }
// Permanently deletes the account. Posts and subscriptions are removed; sessions,
// tokens and recovery codes go by cascade. Payment records are kept for accounting
// with the user link cleared.
router.delete('/', async (req, res) => {
  const { password } = req.body || {};
  if (typeof password !== 'string' || password.length === 0) {
    return res.status(400).json({ error: 'Password is required to delete the account' });
  }

  const userId = req.user.userId;
  try {
    const user = await db.query('SELECT password_hash FROM users WHERE id = $1', [userId]);
    if (user.rows.length === 0) {
      return res.status(401).json({ error: 'User not found' });
    }
    if (!(await verifyPassword(password, user.rows[0].password_hash))) {
      return res.status(403).json({ error: 'Password is incorrect' });
    }

    // Stripe subscriptions are cancelled at Stripe, which this route does not call, so
    // they must be cancelled first. Crypto periods need no external action and end with
    // the account.
    const paid = await db.query(
      `SELECT 1 FROM subscriptions
       WHERE user_id = $1 AND status = ANY($2) AND stripe_subscription_id IS NOT NULL LIMIT 1`,
      [userId, ENTITLED_STATUSES]
    );
    if (paid.rows.length > 0) {
      return res.status(409).json({ error: 'Cancel your paid subscription before deleting your account' });
    }

    // One statement, so either every change applies or none does
    await db.query(
      `WITH removed_posts AS (
         DELETE FROM posts WHERE user_id = $1 RETURNING id, cid
       ), queued_unpins AS (
         INSERT INTO ipfs_jobs (kind, cid)
         SELECT 'unpin', cid FROM removed_posts WHERE cid IS NOT NULL
         RETURNING id
       ), removed_subscriptions AS (
         DELETE FROM subscriptions WHERE user_id = $1 RETURNING id
       ), removed_purchases AS (
         DELETE FROM crypto_intents WHERE user_id = $1 RETURNING id
       ), detached_payments AS (
         UPDATE payments SET user_id = NULL WHERE user_id = $1 RETURNING id
       )
       DELETE FROM users WHERE id = $1 RETURNING id`,
      [userId]
    );
    return res.status(200).json({ deleted: true });
  } catch (err) {
    console.error('Failed to delete account:', err);
    return res.status(500).json({ error: 'Failed to delete account' });
  }
});

// GET /api/account/did - the caller's decentralized identifier (did:key, Ed25519).
// The key pair is created on first request. Only the public DID document is returned;
// the private key is stored encrypted and never leaves the server through this API.
router.get('/did', async (req, res) => {
  const userId = req.user.userId;
  try {
    let row = await db.query('SELECT did FROM users WHERE id = $1', [userId]);
    if (row.rows.length === 0) {
      return res.status(401).json({ error: 'User not found' });
    }

    if (!row.rows[0].did) {
      const { did, privateKeyDer } = generateDidKeyPair();
      // Only set the DID if none exists yet, so two concurrent requests agree on one
      await db.query(
        `UPDATE users SET did = $2, did_private_key_encrypted = $3
         WHERE id = $1 AND did IS NULL`,
        [userId, did, encrypt(privateKeyDer)]
      );
      row = await db.query('SELECT did FROM users WHERE id = $1', [userId]);
    }

    const did = row.rows[0].did;
    return res.status(200).json({ did, didDocument: didDocument(did) });
  } catch (err) {
    console.error('Failed to load DID:', err);
    return res.status(500).json({ error: 'Failed to load DID' });
  }
});

// GET /api/account/profile - the profile fields the user chooses to publish
router.get('/profile', async (req, res) => {
  try {
    const row = (await db.query('SELECT profile FROM users WHERE id = $1', [req.user.userId])).rows[0];
    if (!row) return res.status(401).json({ error: 'User not found' });
    return res.status(200).json({ profile: row.profile || {} });
  } catch (err) {
    console.error('Failed to load profile:', err);
    return res.status(500).json({ error: 'Failed to load profile' });
  }
});

// PUT /api/account/profile - replaces the profile. Every field is optional; omitted fields are cleared.
// Only these fields are published (dashboard and ActivityPub actor). Nothing else is copied out.
const PROFILE_FIELDS = { displayName: 64, bio: 280, website: 200 };
router.put('/profile', async (req, res) => {
  const input = req.body || {};
  const profile = {};
  for (const [key, max] of Object.entries(PROFILE_FIELDS)) {
    const value = input[key];
    if (value === undefined || value === null || value === '') continue;
    if (typeof value !== 'string' || value.length > max) {
      return res.status(400).json({ error: `${key} must be text, at most ${max} characters` });
    }
    if (key === 'website') {
      let url;
      try { url = new URL(value); } catch { return res.status(400).json({ error: 'website must be a valid URL' }); }
      if (url.protocol !== 'https:') return res.status(400).json({ error: 'website must be an https URL' });
      profile.website = url.toString();
    } else {
      profile[key] = value.trim();
    }
  }
  try {
    await db.query('UPDATE users SET profile = $2, updated_at = NOW() WHERE id = $1', [req.user.userId, JSON.stringify(profile)]);
    return res.status(200).json({ profile });
  } catch (err) {
    console.error('Failed to save profile:', err);
    return res.status(500).json({ error: 'Failed to save profile' });
  }
});

// Enterprise white-label settings. Only Enterprise accounts may set them.
const { currentPlan } = require('../utils/plans');
const BRAND_COLOR = /^#[0-9a-fA-F]{6}$/;

// GET /api/account/branding
router.get('/branding', async (req, res) => {
  try {
    const row = (await db.query('SELECT branding FROM users WHERE id = $1', [req.user.userId])).rows[0];
    if (!row) return res.status(401).json({ error: 'User not found' });
    return res.status(200).json({ branding: row.branding || null });
  } catch (err) {
    console.error('Failed to load branding:', err);
    return res.status(500).json({ error: 'Failed to load branding' });
  }
});

// PUT /api/account/branding  body: { name, logoUrl?, primaryColor? }
router.put('/branding', async (req, res) => {
  try {
    const { plan } = await currentPlan(req.user.userId);
    if (plan !== 'enterprise') {
      return res.status(403).json({ error: 'White-label branding is part of the Enterprise plan' });
    }
    const { name, logoUrl, primaryColor } = req.body || {};
    if (typeof name !== 'string' || name.trim().length === 0 || name.length > 64) {
      return res.status(400).json({ error: 'name is required (at most 64 characters)' });
    }
    const branding = { name: name.trim() };
    if (logoUrl !== undefined && logoUrl !== null && logoUrl !== '') {
      let url;
      try { url = new URL(logoUrl); } catch { return res.status(400).json({ error: 'logoUrl must be a valid URL' }); }
      if (url.protocol !== 'https:') return res.status(400).json({ error: 'logoUrl must be an https URL' });
      branding.logoUrl = url.toString();
    }
    if (primaryColor !== undefined && primaryColor !== null && primaryColor !== '') {
      if (typeof primaryColor !== 'string' || !BRAND_COLOR.test(primaryColor)) {
        return res.status(400).json({ error: 'primaryColor must be a hex colour such as #1a73e8' });
      }
      branding.primaryColor = primaryColor.toLowerCase();
    }
    await db.query('UPDATE users SET branding = $2, updated_at = NOW() WHERE id = $1', [req.user.userId, JSON.stringify(branding)]);
    return res.status(200).json({ branding });
  } catch (err) {
    console.error('Failed to save branding:', err);
    return res.status(500).json({ error: 'Failed to save branding' });
  }
});

module.exports = router;
