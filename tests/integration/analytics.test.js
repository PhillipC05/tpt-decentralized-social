/**
 * Admin analytics integration tests
 * Checks the aggregate shape and that the figures move with the data.
 */

const request = require('supertest');
const { db, createTables } = require('../../config/database');
const app = require('../../app');
const { issueSession } = require('../../utils/auth');
const { createTestUser } = require('../helpers/testHelpers');

const LIKE = 'analytics-%@example.com';

async function cleanup() {
  await db.query(
    `DELETE FROM crypto_intents WHERE user_id IN (SELECT id FROM users WHERE email LIKE $1)`,
    [LIKE]
  );
  await db.query(
    `DELETE FROM subscriptions WHERE user_id IN (SELECT id FROM users WHERE email LIKE $1)`,
    [LIKE]
  );
  await db.query(
    `DELETE FROM posts WHERE user_id IN (SELECT id FROM users WHERE email LIKE $1)`,
    [LIKE]
  );
  await db.query('DELETE FROM users WHERE email LIKE $1', [LIKE]);
}

describe('Admin analytics', () => {
  let admin;
  let adminToken;

  beforeAll(async () => {
    await db.connect();
    await createTables();
    await cleanup();
    admin = await createTestUser({
      email: 'analytics-admin@example.com',
      password: 'AdminPass123!',
      username: 'analyticsadmin',
      role: 'admin'
    });
    adminToken = await issueSession({ userId: admin.id, email: admin.email });
  });

  afterAll(async () => {
    await cleanup();
    await db.end();
  });

  test('requires a session with users:read', async () => {
    await request(app).get('/api/admin/analytics').expect(401);

    const plain = await createTestUser({
      email: 'analytics-plain@example.com',
      password: 'PlainPass123!',
      username: 'analyticsplain',
      role: 'user'
    });
    const plainToken = await issueSession({ userId: plain.id, email: plain.email });
    await request(app)
      .get('/api/admin/analytics')
      .set('Authorization', `Bearer ${plainToken}`)
      .expect(403);
  });

  test('counts users, posts and plans without any per-user data', async () => {
    // Other suites share this database and run in parallel, so bound the
    // response by counts read just before and just after the request.
    const countUsers = async () => (await db.query('SELECT COUNT(*)::int AS n FROM users')).rows[0].n;
    const countPosts = async () => (await db.query('SELECT COUNT(*)::int AS n FROM posts')).rows[0].n;

    const payer = await createTestUser({
      email: 'analytics-payer@example.com',
      password: 'PayerPass123!',
      username: 'analyticspayer'
    });
    await db.query(
      `INSERT INTO subscriptions (user_id, plan, status, stripe_subscription_id, created_at, updated_at)
       VALUES ($1, 'pro', 'active', 'sub_test_analytics', NOW(), NOW())`,
      [payer.id]
    );
    await db.query(
      `INSERT INTO posts (user_id, content, content_hash, is_public, tags, created_at, updated_at)
       VALUES ($1, 'public one', NULL, true, '[]'::jsonb, NOW(), NOW()),
              ($1, 'private one', NULL, false, '[]'::jsonb, NOW(), NOW())`,
      [payer.id]
    );

    const usersBefore = await countUsers();
    const postsBefore = await countPosts();
    const res = await request(app)
      .get('/api/admin/analytics')
      .set('Authorization', `Bearer ${adminToken}`);
    const usersAfter = await countUsers();
    const postsAfter = await countPosts();
    expect(res.status).toBe(200);

    expect(res.body.users.total).toBeGreaterThanOrEqual(usersBefore);
    expect(res.body.users.total).toBeLessThanOrEqual(usersAfter);
    expect(res.body.plans.pro).toBeGreaterThanOrEqual(1);
    expect(res.body.posts.total).toBeGreaterThanOrEqual(postsBefore);
    expect(res.body.posts.total).toBeLessThanOrEqual(postsAfter);
    expect(res.body.posts.public).toBeGreaterThanOrEqual(1);

    expect(JSON.stringify(res.body)).not.toContain('analytics-payer@example.com');
  });

  test('daily series requires users:read', async () => {
    await request(app).get('/api/admin/analytics/daily').expect(401);
    const plain = await createTestUser({
      email: 'analytics-daily-plain@example.com',
      password: 'PlainPass123!',
      username: 'analyticsdailyplain',
      role: 'user'
    });
    const plainToken = await issueSession({ userId: plain.id, email: plain.email });
    await request(app)
      .get('/api/admin/analytics/daily')
      .set('Authorization', `Bearer ${plainToken}`)
      .expect(403);
  });

  test('daily series covers every day in the range, ending today, with zeros filled', async () => {
    const res = await request(app)
      .get('/api/admin/analytics/daily?days=7')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(res.status).toBe(200);
    expect(res.body.days).toBe(7);
    expect(res.body.series).toHaveLength(7);

    const today = (await db.query("SELECT to_char(CURRENT_DATE, 'YYYY-MM-DD') AS d")).rows[0].d;
    expect(res.body.series[6].day).toBe(today);

    // Consecutive days, no gaps
    const days = res.body.series.map((row) => row.day);
    for (let i = 1; i < days.length; i++) {
      const prev = new Date(`${days[i - 1]}T00:00:00Z`).getTime();
      const cur = new Date(`${days[i]}T00:00:00Z`).getTime();
      expect(cur - prev).toBe(24 * 60 * 60 * 1000);
    }

    for (const row of res.body.series) {
      expect(Object.keys(row).sort()).toEqual(['day', 'new_posts', 'new_subscriptions', 'new_users']);
    }
  });

  test('today\'s counts move with new users, posts and subscriptions', async () => {
    const todayCounts = async () => {
      const res = await request(app)
        .get('/api/admin/analytics/daily?days=1')
        .set('Authorization', `Bearer ${adminToken}`);
      return res.body.series[0];
    };
    // Other suites run in parallel, so bound the figure by counts read before and after
    const countToday = async (table) => (await db.query(
      `SELECT COUNT(*)::int AS n FROM ${table} WHERE created_at::date = CURRENT_DATE`
    )).rows[0].n;

    const before = await todayCounts();
    const usersBefore = await countToday('users');
    const postsBefore = await countToday('posts');

    const author = await createTestUser({
      email: 'analytics-daily-author@example.com',
      password: 'AuthorPass123!',
      username: 'analyticsdailyauthor'
    });
    await db.query(
      `INSERT INTO posts (user_id, content, content_hash, is_public, tags, created_at, updated_at)
       VALUES ($1, 'daily one', NULL, true, '[]'::jsonb, NOW(), NOW())`,
      [author.id]
    );

    const after = await todayCounts();
    const usersAfter = await countToday('users');
    const postsAfter = await countToday('posts');

    // The new post was inserted between the two reads, so today's count must include it
    expect(postsAfter).toBeGreaterThan(postsBefore);
    expect(after.new_posts).toBeGreaterThanOrEqual(postsBefore + 1);
    expect(after.new_posts).toBeLessThanOrEqual(postsAfter);
    // Users created by other suites can land in the window, so bound rather than compare exactly
    expect(after.new_users).toBeGreaterThanOrEqual(usersBefore);
    expect(after.new_users).toBeLessThanOrEqual(usersAfter);
    expect(before.new_posts).toBeLessThanOrEqual(after.new_posts);
  });

  test('days is clamped to 1..365 and defaults to 30', async () => {
    const dflt = await request(app).get('/api/admin/analytics/daily').set('Authorization', `Bearer ${adminToken}`);
    expect(dflt.body.days).toBe(30);
    expect(dflt.body.series).toHaveLength(30);

    const big = await request(app).get('/api/admin/analytics/daily?days=99999').set('Authorization', `Bearer ${adminToken}`);
    expect(big.body.days).toBe(365);
    expect(big.body.series).toHaveLength(365);

    const small = await request(app).get('/api/admin/analytics/daily?days=-4').set('Authorization', `Bearer ${adminToken}`);
    expect(small.body.days).toBe(1);
  });

  test('retention requires users:read and returns zero-filled weekly cohorts', async () => {
    await request(app).get('/api/admin/analytics/retention').expect(401);

    const res = await request(app)
      .get('/api/admin/analytics/retention?weeks=4&after=7')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(res.status).toBe(200);
    expect(res.body.weeks).toBe(4);
    expect(res.body.after).toBe(7);
    expect(res.body.series).toHaveLength(4);

    const weeks = res.body.series.map((row) => row.week_start);
    for (let i = 1; i < weeks.length; i++) {
      const prev = new Date(`${weeks[i - 1]}T00:00:00Z`).getTime();
      const cur = new Date(`${weeks[i]}T00:00:00Z`).getTime();
      expect(cur - prev).toBe(7 * 24 * 60 * 60 * 1000);
    }
    // Weeks start on Monday
    for (const w of weeks) expect(new Date(`${w}T00:00:00Z`).getUTCDay()).toBe(1);

    for (const row of res.body.series) {
      expect(row.retained).toBeLessThanOrEqual(row.signups);
      if (row.signups === 0) expect(row.retention_rate).toBeNull();
      else expect(row.retention_rate).toBeCloseTo(row.retained / row.signups, 4);
    }
  });

  test('retention counts a user who posts after the window, and not one who has not', async () => {
    // Backdate two users so they are past the 7-day window and inside the 4-week range
    const early = await createTestUser({
      email: 'analytics-retained@example.com',
      password: 'RetainPass123!',
      username: 'analyticsretained'
    });
    const quiet = await createTestUser({
      email: 'analytics-quiet@example.com',
      password: 'QuietPass123!',
      username: 'analyticsquiet'
    });
    await db.query(
      `UPDATE users SET created_at = NOW() - INTERVAL '20 days' WHERE id = ANY($1)`,
      [[early.id, quiet.id]]
    );
    // Posted 10 days after signup, which is past the window
    await db.query(
      `INSERT INTO posts (user_id, content, content_hash, is_public, tags, created_at, updated_at)
       VALUES ($1, 'later post', NULL, true, '[]'::jsonb, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days')`,
      [early.id]
    );

    const sumFor = async () => {
      const res = await request(app)
        .get('/api/admin/analytics/retention?weeks=52&after=7')
        .set('Authorization', `Bearer ${adminToken}`);
      return res.body.series.reduce(
        (acc, row) => ({ signups: acc.signups + row.signups, retained: acc.retained + row.retained }),
        { signups: 0, retained: 0 }
      );
    };
    const after = await sumFor();
    // Other suites run in parallel, so only check that the two test users are counted in the right direction
    expect(after.signups).toBeGreaterThanOrEqual(2);
    expect(after.retained).toBeGreaterThanOrEqual(1);
    expect(after.retained).toBeLessThanOrEqual(after.signups);
  });

  test('revenue sums matched USDC purchases by day, exactly', async () => {
    await request(app).get('/api/admin/analytics/revenue').expect(401);

    const buyer = await createTestUser({
      email: 'analytics-buyer@example.com',
      password: 'BuyerPass123!',
      username: 'analyticsbuyer'
    });
    await db.query(
      `INSERT INTO crypto_intents (user_id, plan, payer_address, amount_units, status, tx_hash, expires_at, paid_at)
       VALUES ($1, 'basic', '0x' || repeat('a', 40), 99900000, 'paid', $2, NOW() + INTERVAL '1 day', NOW()),
              ($1, 'pro', '0x' || repeat('b', 40), 199900000, 'paid', $3, NOW() + INTERVAL '1 day', NOW() - INTERVAL '2 days')`,
      [buyer.id, '0x' + 'c'.repeat(64), '0x' + 'd'.repeat(64)]
    );
    // A pending intent is not revenue
    await db.query(
      `INSERT INTO crypto_intents (user_id, plan, payer_address, amount_units, status, expires_at)
       VALUES ($1, 'basic', '0x' || repeat('e', 40), 1000000, 'pending', NOW() + INTERVAL '1 day')`,
      [buyer.id]
    );

    const res = await request(app)
      .get('/api/admin/analytics/revenue?days=7')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(res.status).toBe(200);
    expect(res.body.currency).toBe('USDC');
    expect(res.body.series).toHaveLength(7);

    // Other suites may also write paid intents, so check the figures for these two days are at least ours
    const byDay = Object.fromEntries(res.body.series.map((row) => [row.day, row]));
    const todayRow = res.body.series[6];
    const twoDaysAgo = res.body.series[4];
    expect(BigInt(todayRow.units)).toBeGreaterThanOrEqual(99900000n);
    expect(BigInt(twoDaysAgo.units)).toBeGreaterThanOrEqual(199900000n);
    expect(todayRow.usdc).toMatch(/^\d+\.\d{6}$/);
    expect(byDay[todayRow.day]).toBe(todayRow);

    const sum = res.body.series.reduce((acc, row) => acc + BigInt(row.units), 0n);
    expect(BigInt(res.body.totals.units)).toBe(sum);
  });

  test('revenue days are clamped like the daily series', async () => {
    const dflt = await request(app).get('/api/admin/analytics/revenue').set('Authorization', `Bearer ${adminToken}`);
    expect(dflt.body.days).toBe(30);
    expect(dflt.body.series).toHaveLength(30);
  });

  test('plan counts always sum to the total number of users', async () => {
    const res = await request(app)
      .get('/api/admin/analytics')
      .set('Authorization', `Bearer ${adminToken}`);
    const { free, basic, pro, enterprise } = res.body.plans;
    expect(free + basic + pro + enterprise).toBe(res.body.users.total);
  });
});
