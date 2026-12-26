/**
 * Daily anchors: a Merkle root over the content hashes of that day's public posts.
 *   GET  /api/anchors                       list anchors (public)
 *   GET  /api/anchors/:day/proof?hash=...   inclusion proof for one post hash (public)
 *   POST /api/anchors  { day }              build an anchor for a day (governance:manage)
 *
 * Days are the database server's calendar dates. An anchor is written once; it stores the
 * leaves it was built from, so proofs keep working after posts are deleted.
 * This publishes a root that anyone can check. It does not write the root to a blockchain.
 */

const express = require('express');
const { db } = require('../config/database');
const { authenticate } = require('../utils/auth');
const { requirePermission } = require('../middleware/permissions');
const { merkleRoot, merkleProof, verifyProof } = require('../utils/merkle');

const router = express.Router();
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

function present(row) {
  return { day: row.day_text, root: row.root, leafCount: row.leaf_count, createdAt: row.created_at };
}

router.get('/', async (req, res) => {
  try {
    const rows = (await db.query(
      `SELECT to_char(day, 'YYYY-MM-DD') AS day_text, root, leaf_count, created_at
       FROM anchors ORDER BY day DESC LIMIT 366`
    )).rows;
    return res.status(200).json({ anchors: rows.map(present) });
  } catch (err) {
    console.error('Failed to list anchors:', err);
    return res.status(500).json({ error: 'Failed to list anchors' });
  }
});

router.get('/:day/proof', async (req, res) => {
  const { day } = req.params;
  const hash = req.query.hash;
  if (!DAY_RE.test(day)) return res.status(400).json({ error: 'day must be YYYY-MM-DD' });
  if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/.test(hash)) {
    return res.status(400).json({ error: 'hash must be a lowercase SHA-256 hex digest' });
  }
  try {
    const anchor = (await db.query(
      `SELECT to_char(day, 'YYYY-MM-DD') AS day_text, root, leaf_count, leaves
       FROM anchors WHERE day = $1`, [day]
    )).rows[0];
    if (!anchor) return res.status(404).json({ error: 'No anchor for that day' });
    const proof = merkleProof(anchor.leaves, hash);
    if (!proof) return res.status(404).json({ error: 'That hash is not in the anchor for this day' });
    return res.status(200).json({
      day,
      root: anchor.root,
      leaf: hash,
      steps: proof.steps,
      valid: verifyProof({ leaf: hash, root: anchor.root, steps: proof.steps })
    });
  } catch (err) {
    console.error('Failed to build proof:', err);
    return res.status(500).json({ error: 'Failed to build proof' });
  }
});

router.post('/', authenticate, requirePermission('governance:manage'), async (req, res) => {
  const { day } = req.body || {};
  if (typeof day !== 'string' || !DAY_RE.test(day) || Number.isNaN(Date.parse(day))) {
    return res.status(400).json({ error: 'day must be a date, YYYY-MM-DD' });
  }
  try {
    const existing = await db.query('SELECT 1 FROM anchors WHERE day = $1', [day]);
    if (existing.rows.length > 0) return res.status(409).json({ error: 'That day is already anchored' });

    const leaves = (await db.query(
      `SELECT content_hash FROM posts
       WHERE is_public = TRUE AND content_hash IS NOT NULL AND created_at::date = $1::date`,
      [day]
    )).rows.map((r) => r.content_hash);
    const root = merkleRoot(leaves);
    if (root === null) return res.status(409).json({ error: 'There are no public posts on that day to anchor' });

    const inserted = await db.query(
      `INSERT INTO anchors (day, root, leaf_count, leaves)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (day) DO NOTHING
       RETURNING to_char(day, 'YYYY-MM-DD') AS day_text, root, leaf_count, created_at`,
      [day, root, new Set(leaves).size, JSON.stringify([...new Set(leaves)].sort())]
    );
    if (inserted.rows.length === 0) return res.status(409).json({ error: 'That day is already anchored' });
    return res.status(201).json(present(inserted.rows[0]));
  } catch (err) {
    console.error('Failed to create anchor:', err);
    return res.status(500).json({ error: 'Failed to create anchor' });
  }
});

module.exports = router;
