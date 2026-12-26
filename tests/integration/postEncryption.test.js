/**
 * Post text is stored encrypted, returned in plaintext, and the hash is over the plaintext.
 */

const crypto = require('crypto');
const request = require('supertest');
const { db, createTables } = require('../../config/database');
const app = require('../../app');
const { issueSession } = require('../../utils/auth');
const { createTestUser } = require('../helpers/testHelpers');

const LIKE = 'postenc-%';

async function cleanup() {
  await db.query('DELETE FROM posts WHERE user_id IN (SELECT id FROM users WHERE email LIKE $1)', [LIKE]);
  await db.query('DELETE FROM users WHERE email LIKE $1', [LIKE]);
}

describe('Post encryption at rest', () => {
  let author;
  let token;

  beforeAll(async () => {
    await db.connect();
    await createTables();
    await cleanup();
    author = await createTestUser({
      email: 'postenc-author@example.com',
      password: 'EncPass123!',
      username: 'postencauthor'
    });
    token = await issueSession({ userId: author.id, email: author.email });
  });

  afterAll(async () => {
    await cleanup();
    await db.end();
  });

  test('a new post is stored encrypted and answered in plaintext', async () => {
    const text = 'a private thought about tea';
    const res = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${token}`)
      .send({ content: text, isPublic: true });
    expect(res.status).toBe(201);
    expect(res.body.content).toBe(text);
    expect(res.body).not.toHaveProperty('content_encrypted');

    const row = (await db.query(
      'SELECT content, content_encrypted, content_hash FROM posts WHERE id = $1', [res.body.id]
    )).rows[0];
    expect(row.content_encrypted).toBe(true);
    expect(row.content).not.toContain('tea');
    expect(row.content_hash).toBe(crypto.createHash('sha256').update(text, 'utf8').digest('hex'));
  });

  test('the feed returns plaintext for the author', async () => {
    const res = await request(app).get('/api/posts').set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(200);
    expect(res.body.map((p) => p.content)).toContain('a private thought about tea');
  });

  test('a plaintext row whose text looks encrypted is returned unchanged', async () => {
    const text = 'v1:abc:def:012';
    await db.query(
      `INSERT INTO posts (user_id, content, content_hash, is_public, tags, created_at, updated_at)
       VALUES ($1, $2, NULL, true, '[]'::jsonb, NOW(), NOW())`,
      [author.id, text]
    );
    const res = await request(app).get('/api/posts').set('Authorization', `Bearer ${token}`);
    expect(res.body.map((p) => p.content)).toContain(text);
  });

  test('the account export carries plaintext posts', async () => {
    const res = await request(app).get('/api/account/export').set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(200);
    expect(JSON.stringify(res.body.posts)).toContain('a private thought about tea');
  });
});
