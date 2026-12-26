const express = require('express');
const { db } = require('../config/database');
const { authenticate } = require('../utils/auth');
const { requirePermission } = require('../middleware/permissions');
const { ENTITLED_STATUSES, ENTITLED_PERIOD_SQL } = require('../utils/plans');
const { formatUsdc } = require('../utils/chainWatcher');

// Refund decisions are due this many days after a transfer is seen
const REFUND_DAYS = 14;

const router = express.Router();

const MAX_PAGE_SIZE = 100;

// Every admin route requires a live session and the matching permission
router.use(authenticate);

// GET /api/admin/users?limit=50&offset=0
router.get('/users', requirePermission('users:read'), async (req, res) => {
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), MAX_PAGE_SIZE);
  const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);

  try {
    const result = await db.query(
      `SELECT id, username, email, role, email_verified, created_at
       FROM users ORDER BY id LIMIT $1 OFFSET $2`,
      [limit, offset]
    );
    return res.status(200).json({ users: result.rows, limit, offset });
  } catch (err) {
    console.error('Failed to list users:', err);
    return res.status(500).json({ error: 'Failed to list users' });
  }
});

// GET /api/admin/crypto/unmatched?limit=50&offset=0
// Open transfers to the merchant address that did not match a purchase. Each needs a
// decision (refund or dismiss) within REFUND_DAYS of being seen.
router.get('/crypto/unmatched', requirePermission('payments:read'), async (req, res) => {
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), MAX_PAGE_SIZE);
  const offset = Math.max(parseInt(req.query.offset, 10) || 0, 0);
  try {
    const result = await db.query(
      `SELECT id, block_number, payer_address, amount_units, seen_at,
              seen_at + ($3 || ' days')::interval AS due_by
       FROM crypto_transfers
       WHERE intent_id IS NULL AND resolution IS NULL
       ORDER BY seen_at, block_number LIMIT $1 OFFSET $2`,
      [limit, offset, String(REFUND_DAYS)]
    );
    return res.status(200).json({ transfers: result.rows, limit, offset });
  } catch (err) {
    console.error('Failed to list unmatched transfers:', err);
    return res.status(500).json({ error: 'Failed to list unmatched transfers' });
  }
});

const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;

// POST /api/admin/crypto/transfers/:id/resolve  body: { action: 'refunded' | 'dismissed', refundTxHash? }
// Records the decision. The refund itself is sent from the merchant wallet by hand;
// this endpoint records the transaction hash of that refund.
router.post('/crypto/transfers/:id/resolve', requirePermission('payments:manage'), async (req, res) => {
  const id = String(req.params.id);
  const { action, refundTxHash } = req.body || {};
  if (action !== 'refunded' && action !== 'dismissed') {
    return res.status(400).json({ error: "action must be 'refunded' or 'dismissed'" });
  }
  if (action === 'refunded' && (typeof refundTxHash !== 'string' || !TX_HASH_RE.test(refundTxHash))) {
    return res.status(400).json({ error: 'refundTxHash is required for a refund' });
  }
  try {
    const result = await db.query(
      `UPDATE crypto_transfers
       SET resolution = $2, refund_tx_hash = $3, resolved_at = NOW(), resolved_by = $4
       WHERE id = $1 AND intent_id IS NULL AND resolution IS NULL
       RETURNING id, resolution, refund_tx_hash, resolved_at`,
      [id, action, action === 'refunded' ? refundTxHash : null, req.user.userId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'No open unmatched transfer with that id' });
    }
    return res.status(200).json(result.rows[0]);
  } catch (err) {
    console.error('Failed to resolve transfer:', err);
    return res.status(500).json({ error: 'Failed to resolve transfer' });
  }
});

// GET /api/admin/analytics - aggregate counts only; no per-user data is returned
router.get('/analytics', requirePermission('users:read'), async (req, res) => {
  try {
    const [users, posts, plans] = await Promise.all([
      db.query(
        `SELECT COUNT(*)::int AS total,
                COUNT(*) FILTER (WHERE email_verified)::int AS verified,
                COUNT(*) FILTER (WHERE mfa_enabled)::int AS mfa_enabled,
                COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '30 days')::int AS new_last_30_days
         FROM users`
      ),
      db.query(
        `SELECT COUNT(*)::int AS total,
                COUNT(*) FILTER (WHERE is_public)::int AS public
         FROM posts`
      ),
      // Latest entitled subscription per user, the same rule as utils/plans.js currentPlan()
      db.query(
        `SELECT plan, COUNT(*)::int AS users FROM (
           SELECT DISTINCT ON (user_id) user_id, plan
           FROM subscriptions WHERE status = ANY($1) AND ${ENTITLED_PERIOD_SQL}
           ORDER BY user_id, updated_at DESC
         ) latest
         GROUP BY plan`,
        [ENTITLED_STATUSES]
      )
    ]);

    const u = users.rows[0];
    const planCounts = { free: 0, basic: 0, pro: 0, enterprise: 0 };
    for (const row of plans.rows) planCounts[row.plan] = row.users;
    // Accounts with no entitled subscription are on Free
    const entitledUsers = Object.values(planCounts).reduce((sum, n) => sum + n, 0);
    planCounts.free += u.total - entitledUsers;

    return res.status(200).json({
      users: { total: u.total, verified: u.verified, mfaEnabled: u.mfa_enabled, newLast30Days: u.new_last_30_days },
      posts: posts.rows[0],
      plans: planCounts
    });
  } catch (err) {
    console.error('Failed to load analytics:', err);
    return res.status(500).json({ error: 'Failed to load analytics' });
  }
});

// GET /api/admin/analytics/daily?days=30
// Daily counts of new users, posts and subscriptions for the last `days` days (today included).
// Every day in the range is returned, with 0 where nothing happened. Counts only; no per-user data.
const MAX_DAILY_DAYS = 365;
router.get('/analytics/daily', requirePermission('users:read'), async (req, res) => {
  const days = Math.min(Math.max(parseInt(req.query.days, 10) || 30, 1), MAX_DAILY_DAYS);
  try {
    const result = await db.query(
      `WITH bounds AS (
         SELECT (CURRENT_DATE - ($1::int - 1))::date AS first_day
       ),
       series AS (
         SELECT generate_series(first_day, CURRENT_DATE, INTERVAL '1 day')::date AS day
         FROM bounds
       ),
       new_users AS (
         SELECT created_at::date AS day, COUNT(*)::int AS n
         FROM users WHERE created_at::date >= (SELECT first_day FROM bounds)
         GROUP BY 1
       ),
       new_posts AS (
         SELECT created_at::date AS day, COUNT(*)::int AS n
         FROM posts WHERE created_at::date >= (SELECT first_day FROM bounds)
         GROUP BY 1
       ),
       new_subscriptions AS (
         SELECT created_at::date AS day, COUNT(*)::int AS n
         FROM subscriptions WHERE created_at::date >= (SELECT first_day FROM bounds)
         GROUP BY 1
       )
       SELECT to_char(series.day, 'YYYY-MM-DD') AS day,
              COALESCE(new_users.n, 0) AS new_users,
              COALESCE(new_posts.n, 0) AS new_posts,
              COALESCE(new_subscriptions.n, 0) AS new_subscriptions
       FROM series
       LEFT JOIN new_users ON new_users.day = series.day
       LEFT JOIN new_posts ON new_posts.day = series.day
       LEFT JOIN new_subscriptions ON new_subscriptions.day = series.day
       ORDER BY series.day`,
      [days]
    );
    return res.status(200).json({ days, series: result.rows });
  } catch (err) {
    console.error('Failed to load daily analytics:', err);
    return res.status(500).json({ error: 'Failed to load daily analytics' });
  }
});

// GET /api/admin/analytics/retention?weeks=12&after=7
// Signup cohorts by ISO week (Monday start), oldest first, zeros filled.
// A user is retained if they created a post at least `after` days after signing up.
// Only users who signed up at least `after` days ago are counted, so every counted user
// has had the full window. Counts only; no per-user data.
const MAX_RETENTION_WEEKS = 52;
const MAX_RETENTION_AFTER_DAYS = 90;
router.get('/analytics/retention', requirePermission('users:read'), async (req, res) => {
  const weeks = Math.min(Math.max(parseInt(req.query.weeks, 10) || 12, 1), MAX_RETENTION_WEEKS);
  const after = Math.min(Math.max(parseInt(req.query.after, 10) || 7, 1), MAX_RETENTION_AFTER_DAYS);
  try {
    const result = await db.query(
      `WITH bounds AS (
         SELECT (date_trunc('week', CURRENT_DATE)::date - ($1::int - 1) * 7) AS first_week,
                date_trunc('week', CURRENT_DATE)::date AS last_week
       ),
       series AS (
         SELECT generate_series(first_week, last_week, INTERVAL '7 days')::date AS week_start
         FROM bounds
       ),
       cohort_users AS (
         SELECT u.id, u.created_at,
                date_trunc('week', u.created_at)::date AS week_start
         FROM users u, bounds b
         WHERE u.created_at::date >= b.first_week
           AND u.created_at <= NOW() - ($2::int * INTERVAL '1 day')
       ),
       cohorts AS (
         SELECT cu.week_start,
                COUNT(*)::int AS signups,
                COUNT(*) FILTER (WHERE EXISTS (
                  SELECT 1 FROM posts p
                  WHERE p.user_id = cu.id
                    AND p.created_at >= cu.created_at + ($2::int * INTERVAL '1 day')
                ))::int AS retained
         FROM cohort_users cu
         GROUP BY cu.week_start
       )
       SELECT to_char(series.week_start, 'YYYY-MM-DD') AS week_start,
              COALESCE(cohorts.signups, 0) AS signups,
              COALESCE(cohorts.retained, 0) AS retained
       FROM series
       LEFT JOIN cohorts ON cohorts.week_start = series.week_start
       ORDER BY series.week_start`,
      [weeks, after]
    );
    const series = result.rows.map((row) => ({
      week_start: row.week_start,
      signups: row.signups,
      retained: row.retained,
      retention_rate: row.signups > 0 ? Number((row.retained / row.signups).toFixed(4)) : null
    }));
    return res.status(200).json({ weeks, after, series });
  } catch (err) {
    console.error('Failed to load retention analytics:', err);
    return res.status(500).json({ error: 'Failed to load retention analytics' });
  }
});

// GET /api/admin/analytics/revenue?days=30
// Daily crypto revenue: USDC from purchases matched to a pending intent, by the day each was paid.
// Zeros filled. Amounts are exact: `units` is the base-unit total (6 decimals), `usdc` the same formatted.
// Refunds of matched purchases are not recorded in the database, so this is gross revenue.
router.get('/analytics/revenue', requirePermission('users:read'), async (req, res) => {
  const days = Math.min(Math.max(parseInt(req.query.days, 10) || 30, 1), MAX_DAILY_DAYS);
  try {
    const result = await db.query(
      `WITH bounds AS (
         SELECT (CURRENT_DATE - ($1::int - 1))::date AS first_day
       ),
       series AS (
         SELECT generate_series(first_day, CURRENT_DATE, INTERVAL '1 day')::date AS day
         FROM bounds
       ),
       paid AS (
         SELECT paid_at::date AS day, COUNT(*)::int AS payments, SUM(amount_units) AS units
         FROM crypto_intents
         WHERE status = 'paid' AND paid_at IS NOT NULL
           AND paid_at::date >= (SELECT first_day FROM bounds)
         GROUP BY 1
       )
       SELECT to_char(series.day, 'YYYY-MM-DD') AS day,
              COALESCE(paid.payments, 0) AS payments,
              COALESCE(paid.units, 0)::text AS units
       FROM series
       LEFT JOIN paid ON paid.day = series.day
       ORDER BY series.day`,
      [days]
    );
    let totalUnits = 0n;
    let totalPayments = 0;
    const series = result.rows.map((row) => {
      const units = BigInt(row.units.split('.')[0]);
      totalUnits += units;
      totalPayments += row.payments;
      return { day: row.day, payments: row.payments, units: units.toString(), usdc: formatUsdc(units) };
    });
    return res.status(200).json({
      days,
      currency: 'USDC',
      totals: { payments: totalPayments, units: totalUnits.toString(), usdc: formatUsdc(totalUnits) },
      series
    });
  } catch (err) {
    console.error('Failed to load revenue analytics:', err);
    return res.status(500).json({ error: 'Failed to load revenue analytics' });
  }
});

// POST /api/admin/users/:id/role  body: { role: 'user' | 'admin' }
// The only API that changes a role. Every change is written to admin_audit. Admins cannot change
// their own role, so an admin cannot lock the platform out by demoting themselves.
const ROLES = ['user', 'admin'];
router.post('/users/:id/role', requirePermission('users:manage'), async (req, res) => {
  const targetId = Number(req.params.id);
  const { role } = req.body || {};
  if (!Number.isInteger(targetId) || targetId <= 0) return res.status(400).json({ error: 'Invalid user id' });
  if (!ROLES.includes(role)) return res.status(400).json({ error: "role must be 'user' or 'admin'" });
  if (targetId === req.user.userId) return res.status(400).json({ error: 'You cannot change your own role' });
  try {
    const before = (await db.query('SELECT role FROM users WHERE id = $1', [targetId])).rows[0];
    if (!before) return res.status(404).json({ error: 'User not found' });
    if (before.role === role) return res.status(200).json({ userId: targetId, role, changed: false });
    await db.query('UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1', [targetId, role]);
    await db.query(
      `INSERT INTO admin_audit (actor_id, action, target_user_id, detail) VALUES ($1, 'set_role', $2, $3)`,
      [req.user.userId, targetId, JSON.stringify({ from: before.role, to: role })]
    );
    return res.status(200).json({ userId: targetId, role, changed: true });
  } catch (err) {
    console.error('Failed to change role:', err);
    return res.status(500).json({ error: 'Failed to change role' });
  }
});

module.exports = router;
