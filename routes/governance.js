/**
 * Governance: proposals with a voting window. Admins (governance:manage) create proposals.
 * Any user with a verified email votes once per proposal while it is open. Results are counts;
 * a voter's own choice is shown only to that voter.
 */

const express = require('express');
const { db } = require('../config/database');
const { authenticate } = require('../utils/auth');
const { requirePermission } = require('../middleware/permissions');

const router = express.Router();
const CHOICES = ['yes', 'no', 'abstain'];
const MAX_TITLE = 200;
const MAX_BODY = 10000;

function statusOf(p, now = new Date()) {
  if (now < new Date(p.opens_at)) return 'upcoming';
  if (now >= new Date(p.closes_at)) return 'closed';
  return 'open';
}

function present(p, extra = {}) {
  return {
    id: p.id,
    title: p.title,
    body: p.body,
    opensAt: new Date(p.opens_at).toISOString(),
    closesAt: new Date(p.closes_at).toISOString(),
    status: statusOf(p),
    ...extra
  };
}

async function tally(proposalId) {
  const rows = (await db.query(
    'SELECT choice, COUNT(*)::int AS n FROM votes WHERE proposal_id = $1 GROUP BY choice', [proposalId]
  )).rows;
  const counts = { yes: 0, no: 0, abstain: 0 };
  for (const r of rows) counts[r.choice] = r.n;
  return { ...counts, total: counts.yes + counts.no + counts.abstain };
}

router.get('/proposals', authenticate, async (req, res) => {
  try {
    const rows = (await db.query('SELECT * FROM proposals ORDER BY opens_at DESC, id DESC LIMIT 100')).rows;
    return res.status(200).json(rows.map((p) => present(p)));
  } catch (err) {
    console.error('Failed to list proposals:', err);
    return res.status(500).json({ error: 'Failed to list proposals' });
  }
});

router.get('/proposals/:id', authenticate, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid proposal id' });
  try {
    const p = (await db.query('SELECT * FROM proposals WHERE id = $1', [id])).rows[0];
    if (!p) return res.status(404).json({ error: 'Proposal not found' });
    const mine = (await db.query(
      'SELECT choice FROM votes WHERE proposal_id = $1 AND user_id = $2', [id, req.user.userId]
    )).rows[0];
    return res.status(200).json(present(p, { tally: await tally(id), yourVote: mine ? mine.choice : null }));
  } catch (err) {
    console.error('Failed to load proposal:', err);
    return res.status(500).json({ error: 'Failed to load proposal' });
  }
});

router.post('/proposals/:id/votes', authenticate, async (req, res) => {
  const id = Number(req.params.id);
  const { choice } = req.body || {};
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Invalid proposal id' });
  if (!CHOICES.includes(choice)) return res.status(400).json({ error: 'choice must be yes, no or abstain' });
  try {
    const user = (await db.query('SELECT email_verified FROM users WHERE id = $1', [req.user.userId])).rows[0];
    if (!user) return res.status(401).json({ error: 'User not found' });
    if (!user.email_verified) return res.status(403).json({ error: 'Verify your email before you vote' });

    const p = (await db.query('SELECT * FROM proposals WHERE id = $1', [id])).rows[0];
    if (!p) return res.status(404).json({ error: 'Proposal not found' });
    if (statusOf(p) !== 'open') return res.status(409).json({ error: 'Voting is not open for this proposal' });

    const inserted = await db.query(
      `INSERT INTO votes (proposal_id, user_id, choice) VALUES ($1, $2, $3)
       ON CONFLICT (proposal_id, user_id) DO NOTHING RETURNING choice`,
      [id, req.user.userId, choice]
    );
    if (inserted.rows.length === 0) return res.status(409).json({ error: 'You have already voted on this proposal' });
    return res.status(201).json({ proposalId: id, yourVote: choice });
  } catch (err) {
    console.error('Failed to record vote:', err);
    return res.status(500).json({ error: 'Failed to record vote' });
  }
});

router.post('/proposals', authenticate, requirePermission('governance:manage'), async (req, res) => {
  const { title, body, opensAt, closesAt } = req.body || {};
  if (typeof title !== 'string' || title.trim().length === 0 || title.length > MAX_TITLE) {
    return res.status(400).json({ error: `title is required (at most ${MAX_TITLE} characters)` });
  }
  if (typeof body !== 'string' || body.trim().length === 0 || body.length > MAX_BODY) {
    return res.status(400).json({ error: `body is required (at most ${MAX_BODY} characters)` });
  }
  const opens = new Date(opensAt);
  const closes = new Date(closesAt);
  if (Number.isNaN(opens.getTime()) || Number.isNaN(closes.getTime()) || closes <= opens) {
    return res.status(400).json({ error: 'opensAt and closesAt must be dates, with closesAt after opensAt' });
  }
  try {
    const created = await db.query(
      `INSERT INTO proposals (title, body, created_by, opens_at, closes_at)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [title.trim(), body, req.user.userId, opens.toISOString(), closes.toISOString()]
    );
    return res.status(201).json(present(created.rows[0]));
  } catch (err) {
    console.error('Failed to create proposal:', err);
    return res.status(500).json({ error: 'Failed to create proposal' });
  }
});

module.exports = router;
