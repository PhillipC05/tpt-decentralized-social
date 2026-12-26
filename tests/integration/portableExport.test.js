/**
 * Portable account export integration tests
 * Checks the versioned format, that every post re-verifies from its content, and that
 * no secrets or billing records are included.
 */

const request = require('supertest');
const { db, createTables } = require('../../config/database');
const app = require('../../app');
const { issueSession } = require('../../utils/auth');
const { createTestUser } = require('../helpers/testHelpers');
const { rawCid } = require('../../utils/ipfs');
const { contentHashOf, verifyPortableExport, FORMAT, VERSION } = require('../../utils/portability');

const LIKE = 'portable-%@example.com';

async function cleanup() {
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

async function makeUser(name) {
  const user = await createTestUser({
    email: `portable-${name}@example.com`,
    password: 'TestPassword123!',
    username: `portable${name}`
  });
  const token = await issueSession({ userId: user.id, email: user.email });
  return { ...user, token };
}

async function insertPost(userId, content, { cid = null, isPublic = true } = {}) {
  await db.query(
    `INSERT INTO posts (user_id, content, content_hash, cid, is_public, tags, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, '["news"]'::jsonb, NOW(), NOW())`,
    [userId, content, contentHashOf(content), cid, isPublic]
  );
}

describe('Portable account export', () => {
  beforeAll(async () => {
    await db.connect();
    await createTables();
    await cleanup();
  });

  afterAll(async () => {
    await cleanup();
    await db.end();
  });

  test('requires authentication', async () => {
    await request(app).get('/api/account/export/portable').expect(401);
  });

  test('returns the versioned format with the account and its posts', async () => {
    const user = await makeUser('basic');
    await insertPost(user.id, 'Hello, portable world');

    const res = await request(app)
      .get('/api/account/export/portable')
      .set('Authorization', `Bearer ${user.token}`);
    expect(res.status).toBe(200);
    expect(res.headers['content-disposition']).toContain('account-export-portable.json');

    expect(res.body.format).toBe(FORMAT);
    expect(res.body.version).toBe(VERSION);
    expect(res.body.account.username).toBe(user.username);
    expect(res.body.account.email).toBe(user.email);
    expect(res.body.posts).toHaveLength(1);

    const post = res.body.posts[0];
    expect(post.content).toBe('Hello, portable world');
    expect(post.contentHash).toBe(contentHashOf('Hello, portable world'));
    expect(post.cid).toBeNull();
    expect(post.isPublic).toBe(true);
    expect(post.tags).toEqual(['news']);
    expect(new Date(post.createdAt).toISOString()).toBe(post.createdAt);
  });

  test('every exported post re-verifies from its content', async () => {
    const user = await makeUser('verify');
    await insertPost(user.id, 'first post');
    await insertPost(user.id, 'second post, with ünïcödé and emoji 🙂');
    await insertPost(user.id, 'pinned post', { cid: rawCid('pinned post') });

    const res = await request(app)
      .get('/api/account/export/portable')
      .set('Authorization', `Bearer ${user.token}`);
    expect(res.body.posts).toHaveLength(3);

    const result = verifyPortableExport(res.body);
    expect(result.problems).toEqual([]);
    expect(result.ok).toBe(true);

    const pinned = res.body.posts.find((p) => p.content === 'pinned post');
    expect(pinned.cid).toBe(rawCid('pinned post'));
    expect(pinned.cid.startsWith('b')).toBe(true);
  });

  test('stored content hashes agree with the hash recomputed from content', async () => {
    const user = await makeUser('stored');
    await insertPost(user.id, 'stored hash check');
    const stored = (await db.query(
      'SELECT content, content_hash FROM posts WHERE user_id = $1',
      [user.id]
    )).rows;
    for (const row of stored) {
      expect(row.content_hash).toBe(contentHashOf(row.content));
    }
  });

  test('identity is null until the account has a DID, and the export does not create one', async () => {
    const user = await makeUser('identity');

    const before = await request(app)
      .get('/api/account/export/portable')
      .set('Authorization', `Bearer ${user.token}`);
    expect(before.body.identity).toBeNull();
    const stillNone = (await db.query('SELECT did FROM users WHERE id = $1', [user.id])).rows[0];
    expect(stillNone.did).toBeNull();

    const didRes = await request(app)
      .get('/api/account/did')
      .set('Authorization', `Bearer ${user.token}`);
    const after = await request(app)
      .get('/api/account/export/portable')
      .set('Authorization', `Bearer ${user.token}`);
    expect(after.body.identity.did).toBe(didRes.body.did);
    expect(after.body.identity.didDocument).toEqual(didRes.body.didDocument);
    expect(verifyPortableExport(after.body).ok).toBe(true);
  });

  test('contains no secrets and no billing or payment records', async () => {
    const user = await makeUser('secrets');
    await db.query(
      `INSERT INTO subscriptions (user_id, plan, status, stripe_subscription_id, created_at, updated_at)
       VALUES ($1, 'pro', 'active', 'sub_portable_secrets', NOW(), NOW())`,
      [user.id]
    );

    const res = await request(app)
      .get('/api/account/export/portable')
      .set('Authorization', `Bearer ${user.token}`);
    const text = JSON.stringify(res.body);

    for (const key of ['password', 'mfa_secret', 'mfa', 'recovery', 'session', 'private', 'stripe', 'subscriptions', 'payments', 'cryptoPurchases']) {
      expect(text.toLowerCase()).not.toContain(`"${key}`);
    }
    expect(text).not.toContain('sub_portable_secrets');
    expect(res.body.subscriptions).toBeUndefined();
    expect(res.body.payments).toBeUndefined();
  });

  test('tampering with a post’s content is detected', async () => {
    const user = await makeUser('tamper');
    await insertPost(user.id, 'original words');

    const res = await request(app)
      .get('/api/account/export/portable')
      .set('Authorization', `Bearer ${user.token}`);
    const doc = structuredClone(res.body);
    doc.posts[0].content = 'edited words';

    const result = verifyPortableExport(doc);
    expect(result.ok).toBe(false);
    expect(result.problems.some((p) => p.includes('contentHash'))).toBe(true);
  });
});
