const crypto = require('crypto');
const express = require('express');
const { db } = require('../config/database');
const { authenticate } = require('../utils/auth');
const { PLANS, currentPlan } = require('../utils/plans');
const { readIpfsConfig, pinContent } = require('../utils/ipfs');
const { enqueuePin } = require('../utils/ipfsJobs');
const { sealPostContent, openPostRow } = require('../utils/postContent');
const { suggestTags } = require('../utils/tags');

const router = express.Router();

const MAX_CONTENT_LENGTH = 5000;
const MAX_TAGS = 10;

/**
 * Validate post input.
 * @returns {string|null} Error message, or null if valid
 */
function validatePost({ content, isPublic, tags }) {
  if (typeof content !== 'string' || content.trim().length === 0) {
    return 'Content is required';
  }
  if (content.length > MAX_CONTENT_LENGTH) {
    return `Content must be at most ${MAX_CONTENT_LENGTH} characters`;
  }
  if (isPublic !== undefined && typeof isPublic !== 'boolean') {
    return 'isPublic must be a boolean';
  }
  if (tags !== undefined) {
    if (!Array.isArray(tags) || tags.length > MAX_TAGS || !tags.every(t => typeof t === 'string')) {
      return `tags must be an array of up to ${MAX_TAGS} strings`;
    }
  }
  return null;
}

// Every post route requires a valid Bearer token
router.use(authenticate);

// GET /api/posts?limit=50&before=<post id>
// The caller's own posts plus public posts from everyone, newest first. Pass the id in the
// X-Next-Cursor header as `before` to get the next page; the header is absent on the last page.
router.get('/', async (req, res) => {
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 100);
  let before = null;
  if (req.query.before !== undefined) {
    before = Number(req.query.before);
    if (!Number.isInteger(before) || before <= 0) return res.status(400).json({ error: 'before must be a post id' });
  }
  try {
    const result = await db.query(
      `SELECT p.*, u.username AS author_name
       FROM posts p
       JOIN users u ON p.user_id = u.id
       WHERE (p.user_id = $1 OR p.is_public = true)
         AND ($3::int IS NULL OR (p.created_at, p.id) < (
           SELECT created_at, id FROM posts WHERE id = $3))
       ORDER BY p.created_at DESC, p.id DESC
       LIMIT $2`,
      [req.user.userId, limit, before]
    );
    const rows = result.rows.map(openPostRow);
    if (rows.length === limit) res.setHeader('X-Next-Cursor', String(rows[rows.length - 1].id));
    return res.status(200).json(rows);
  } catch (err) {
    console.error('Failed to load posts:', err);
    return res.status(500).json({ error: 'Failed to load posts' });
  }
});

// POST /api/posts/suggest-tags  body: { content } - suggestions only; nothing is saved
router.post('/suggest-tags', async (req, res) => {
  const { content } = req.body || {};
  if (typeof content !== 'string' || content.trim().length === 0) {
    return res.status(400).json({ error: 'content is required' });
  }
  if (content.length > MAX_CONTENT_LENGTH) {
    return res.status(400).json({ error: `content must be at most ${MAX_CONTENT_LENGTH} characters` });
  }
  try {
    return res.status(200).json(await suggestTags(content));
  } catch (err) {
    console.error('Tag suggestion failed:', err);
    return res.status(500).json({ error: 'Failed to suggest tags' });
  }
});

// GET /api/posts/:id/distribution - where a pinned post can be fetched from. The content is
// addressed by its CID, so any IPFS node that has it can serve it, and the bytes hash to the CID.
router.get('/:id/distribution', async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid post id' });
  try {
    const row = (await db.query(
      `SELECT p.cid, p.content_hash FROM posts p
       WHERE p.id = $1 AND (p.user_id = $2 OR p.is_public = TRUE)`,
      [id, req.user.userId]
    )).rows[0];
    if (!row) return res.status(404).json({ error: 'Post not found' });
    if (!row.cid) return res.status(409).json({ error: 'This post is not pinned to IPFS yet' });
    const gateways = (process.env.IPFS_PUBLIC_GATEWAYS || 'https://ipfs.io/ipfs/')
      .split(',').map((g) => g.trim()).filter(Boolean)
      .map((g) => (g.endsWith('/') ? g : g + '/') + row.cid);
    return res.status(200).json({ cid: row.cid, contentHash: row.content_hash, gateways });
  } catch (err) {
    console.error('Failed to load distribution:', err);
    return res.status(500).json({ error: 'Failed to load distribution' });
  }
});

// POST /api/posts
router.post('/', async (req, res) => {
  const { content, isPublic = false, tags = [] } = req.body || {};

  const problem = validatePost({ content, isPublic, tags });
  if (problem) {
    return res.status(400).json({ error: problem });
  }

  try {
    const { plan } = await currentPlan(req.user.userId);
    const postLimit = PLANS[plan].postLimit;

    const contentHash = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
    // The limit check and the insert are one statement, so the count cannot be
    // stale when it is read. Unlimited plans pass a NULL limit.
    const result = await db.query(
      `INSERT INTO posts (user_id, content, content_hash, content_encrypted, is_public, tags, created_at, updated_at)
       SELECT $1, $2, $3, TRUE, $4, $5, NOW(), NOW()
       WHERE $6::int IS NULL
          OR (SELECT COUNT(*) FROM posts WHERE user_id = $1) < $6::int
       RETURNING *`,
      [req.user.userId, sealPostContent(content), contentHash, isPublic, JSON.stringify(tags), postLimit]
    );
    if (result.rows.length === 0) {
      return res.status(402).json({
        error: `The ${PLANS[plan].name} plan allows ${postLimit} posts. Upgrade to Pro for unlimited posts.`,
        plan,
        postLimit
      });
    }
    let post = openPostRow(result.rows[0]);

    // Pin after the insert, so a post rejected by the plan limit is never pinned.
    // Best effort: if IPFS is down, the post is saved without a CID.
    const ipfs = readIpfsConfig();
    if (ipfs) {
      try {
        const cid = await pinContent(content, { apiUrl: ipfs.apiUrl });
        const updated = await db.query(
          'UPDATE posts SET cid = $2 WHERE id = $1 RETURNING *',
          [post.id, cid]
        );
        post = openPostRow(updated.rows[0]);
      } catch (err) {
        console.error('IPFS pinning failed; queued for retry:', err.message);
        await enqueuePin(db, post.id);
      }
    }
    return res.status(201).json(post);
  } catch (err) {
    console.error('Failed to create post:', err);
    return res.status(500).json({ error: 'Failed to create post' });
  }
});

module.exports = router;
