/**
 * Integration tests for the newer features: roles, profile and branding, post paging and tags,
 * credentials, governance, end-to-end messages, anchors, ActivityPub, PayPal and Paddle.
 * PayPal and Paddle are stubbed at fetch; no provider is called.
 */

const crypto = require('crypto');
const request = require('supertest');
const { webcrypto } = require('crypto');
const { db, createTables } = require('../../config/database');
const app = require('../../app');
const { issueSession } = require('../../utils/auth');
const { createTestUser } = require('../helpers/testHelpers');
const e2e = require('../../static/js/e2e');

const LIKE = 'feat-%';
const ANCHOR_DAY = '2001-02-03';

async function cleanup() {
  const ids = `(SELECT id FROM users WHERE email LIKE $1)`;
  await db.query(`DELETE FROM e2e_messages WHERE sender_id IN ${ids} OR recipient_id IN ${ids}`, [LIKE]);
  await db.query(`DELETE FROM e2e_public_keys WHERE user_id IN ${ids}`, [LIKE]);
  await db.query(`DELETE FROM votes WHERE user_id IN ${ids}`, [LIKE]);
  await db.query(`DELETE FROM proposals WHERE created_by IN ${ids}`, [LIKE]);
  await db.query(`DELETE FROM admin_audit WHERE actor_id IN ${ids}`, [LIKE]);
  await db.query(`DELETE FROM subscriptions WHERE user_id IN ${ids}`, [LIKE]);
  await db.query(`DELETE FROM posts WHERE user_id IN ${ids}`, [LIKE]);
  await db.query(`DELETE FROM anchors WHERE day = $1`, [ANCHOR_DAY]);
  await db.query(`DELETE FROM payment_events WHERE ref LIKE '%feat-%'`);
  await db.query(`DELETE FROM users WHERE email LIKE $1`, [LIKE]);
}

const sha = (t) => crypto.createHash('sha256').update(t, 'utf8').digest('hex');

describe('newer features', () => {
  let admin, adminToken, alice, aliceToken, bob, bobToken, eve, eveToken, enterprise, enterpriseToken, pro, proToken;

  beforeAll(async () => {
    await db.connect();
    await createTables();
    await cleanup();
    const mk = async (name, role = 'user', verified = true) => {
      const u = await createTestUser({ email: `feat-${name}@example.com`, password: 'FeatPass123!', username: `feat${name}`, role });
      await db.query('UPDATE users SET email_verified = $2 WHERE id = $1', [u.id, verified]);
      return { ...u, token: await issueSession({ userId: u.id, email: u.email }) };
    };
    admin = await mk('admin', 'admin');
    adminToken = admin.token;
    alice = await mk('alice');
    aliceToken = alice.token;
    bob = await mk('bob');
    bobToken = bob.token;
    eve = await mk('eve', 'user', false);
    eveToken = eve.token;
    enterprise = await mk('ent');
    enterpriseToken = enterprise.token;
    pro = await mk('pro');
    proToken = pro.token;
    await db.query(
      `INSERT INTO subscriptions (user_id, plan, status, stripe_subscription_id, created_at, updated_at)
       VALUES ($1, 'enterprise', 'active', 'sub_feat_ent', NOW(), NOW()),
              ($2, 'pro', 'active', 'sub_feat_pro', NOW(), NOW())`,
      [enterprise.id, pro.id]
    );
  });

  afterAll(async () => {
    await cleanup();
    await db.end();
  });

  describe('roles and profile', () => {
    test('only an admin can change a role, and every change is audited', async () => {
      await request(app).post(`/api/admin/users/${bob.id}/role`).set('Authorization', `Bearer ${aliceToken}`)
        .send({ role: 'admin' }).expect(403);
      const res = await request(app).post(`/api/admin/users/${bob.id}/role`).set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'admin' });
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({ changed: true, role: 'admin' });
      const audit = await db.query("SELECT detail FROM admin_audit WHERE actor_id = $1 AND target_user_id = $2", [admin.id, bob.id]);
      expect(audit.rows[0].detail).toEqual({ from: 'user', to: 'admin' });
      await db.query("UPDATE users SET role = 'user' WHERE id = $1", [bob.id]);
    });

    test('an admin cannot change their own role', async () => {
      await request(app).post(`/api/admin/users/${admin.id}/role`).set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'user' }).expect(400);
    });

    test('profile accepts only https websites and clears omitted fields', async () => {
      await request(app).put('/api/account/profile').set('Authorization', `Bearer ${aliceToken}`)
        .send({ website: 'http://insecure.example' }).expect(400);
      const ok = await request(app).put('/api/account/profile').set('Authorization', `Bearer ${aliceToken}`)
        .send({ displayName: '  Alice  ', bio: 'hi', website: 'https://alice.example' });
      expect(ok.status).toBe(200);
      expect(ok.body.profile).toEqual({ displayName: 'Alice', bio: 'hi', website: 'https://alice.example/' });
      const cleared = await request(app).put('/api/account/profile').set('Authorization', `Bearer ${aliceToken}`).send({});
      expect(cleared.body.profile).toEqual({});
    });

    test('white-label branding is refused unless the account is on Enterprise', async () => {
      const body = { name: 'Acme Social', logoUrl: 'https://acme.example/logo.png', primaryColor: '#1A73E8' };
      await request(app).put('/api/account/branding').set('Authorization', `Bearer ${proToken}`).send(body).expect(403);
      const res = await request(app).put('/api/account/branding').set('Authorization', `Bearer ${enterpriseToken}`).send(body);
      expect(res.status).toBe(200);
      expect(res.body.branding).toEqual({ name: 'Acme Social', logoUrl: 'https://acme.example/logo.png', primaryColor: '#1a73e8' });
    });
  });

  describe('posts: paging, tags, distribution', () => {
    test('pages are newest first and carry a cursor until the last page', async () => {
      for (const text of ['page one', 'page two', 'page three']) {
        await request(app).post('/api/posts').set('Authorization', `Bearer ${bobToken}`).send({ content: text, isPublic: true }).expect(201);
      }
      const first = await request(app).get('/api/posts?limit=2').set('Authorization', `Bearer ${bobToken}`);
      expect(first.body).toHaveLength(2);
      expect(first.headers['x-next-cursor']).toBe(String(first.body[1].id));
      const second = await request(app).get(`/api/posts?limit=2&before=${first.headers['x-next-cursor']}`)
        .set('Authorization', `Bearer ${bobToken}`);
      expect(second.body.every((p) => p.id < first.body[1].id)).toBe(true);
      await request(app).get('/api/posts?before=abc').set('Authorization', `Bearer ${bobToken}`).expect(400);
    });

    test('tag suggestions fall back to the local method without an API key', async () => {
      const saved = process.env.ANTHROPIC_API_KEY;
      delete process.env.ANTHROPIC_API_KEY;
      try {
        const res = await request(app).post('/api/posts/suggest-tags').set('Authorization', `Bearer ${bobToken}`)
          .send({ content: 'Gardening gardening tomatoes and the garden soil' });
        expect(res.status).toBe(200);
        expect(res.body.source).toBe('heuristic');
        expect(res.body.tags[0]).toBe('gardening');
      } finally {
        if (saved !== undefined) process.env.ANTHROPIC_API_KEY = saved;
      }
    });

    test('distribution gives gateways only for pinned posts the caller may see', async () => {
      const created = await request(app).post('/api/posts').set('Authorization', `Bearer ${bobToken}`)
        .send({ content: 'not pinned', isPublic: false });
      await request(app).get(`/api/posts/${created.body.id}/distribution`).set('Authorization', `Bearer ${bobToken}`).expect(409);
      await db.query("UPDATE posts SET cid = 'bafkreifeattest' WHERE id = $1", [created.body.id]);
      const res = await request(app).get(`/api/posts/${created.body.id}/distribution`).set('Authorization', `Bearer ${bobToken}`);
      expect(res.body.gateways[0]).toBe('https://ipfs.io/ipfs/bafkreifeattest');
      await request(app).get(`/api/posts/${created.body.id}/distribution`).set('Authorization', `Bearer ${aliceToken}`).expect(404);
    });
  });

  describe('verifiable credentials', () => {
    test('a plan credential verifies, and a changed one does not', async () => {
      const issuer = await request(app).get('/api/credentials/issuer');
      expect(issuer.body.issuer).toMatch(/^did:key:z/);
      const cred = await request(app).get('/api/credentials/plan').set('Authorization', `Bearer ${proToken}`);
      expect(cred.status).toBe(200);
      expect(cred.body.credentialSubject.plan).toBe('pro');
      expect(cred.body.issuer).toBe(issuer.body.issuer);

      const ok = await request(app).post('/api/credentials/verify').send(cred.body);
      expect(ok.body).toMatchObject({ valid: true, trusted: true });

      const forged = { ...cred.body, credentialSubject: { ...cred.body.credentialSubject, plan: 'enterprise' } };
      const bad = await request(app).post('/api/credentials/verify').send(forged);
      expect(bad.body.valid).toBe(false);
    });
  });

  describe('governance', () => {
    const window = (openOffsetMs, closeOffsetMs) => ({
      opensAt: new Date(Date.now() + openOffsetMs).toISOString(),
      closesAt: new Date(Date.now() + closeOffsetMs).toISOString()
    });

    test('only admins create proposals; votes need a verified email, one per person, while open', async () => {
      await request(app).post('/api/governance/proposals').set('Authorization', `Bearer ${aliceToken}`)
        .send({ title: 'Test', body: 'Body', ...window(-1000, 60000) }).expect(403);

      const created = await request(app).post('/api/governance/proposals').set('Authorization', `Bearer ${adminToken}`)
        .send({ title: 'Adopt a rule', body: 'Text of the rule', ...window(-1000, 3600000) });
      expect(created.status).toBe(201);
      const id = created.body.id;

      await request(app).post(`/api/governance/proposals/${id}/votes`).set('Authorization', `Bearer ${eveToken}`)
        .send({ choice: 'yes' }).expect(403);
      await request(app).post(`/api/governance/proposals/${id}/votes`).set('Authorization', `Bearer ${aliceToken}`)
        .send({ choice: 'maybe' }).expect(400);
      await request(app).post(`/api/governance/proposals/${id}/votes`).set('Authorization', `Bearer ${aliceToken}`)
        .send({ choice: 'yes' }).expect(201);
      await request(app).post(`/api/governance/proposals/${id}/votes`).set('Authorization', `Bearer ${aliceToken}`)
        .send({ choice: 'no' }).expect(409);
      await request(app).post(`/api/governance/proposals/${id}/votes`).set('Authorization', `Bearer ${bobToken}`)
        .send({ choice: 'no' }).expect(201);

      const detail = await request(app).get(`/api/governance/proposals/${id}`).set('Authorization', `Bearer ${bobToken}`);
      expect(detail.body.tally).toMatchObject({ yes: 1, no: 1, abstain: 0, total: 2 });
      expect(detail.body.yourVote).toBe('no');
      expect(detail.body.status).toBe('open');
    });

    test('voting is refused once the window has closed', async () => {
      const past = await request(app).post('/api/governance/proposals').set('Authorization', `Bearer ${adminToken}`)
        .send({ title: 'Old', body: 'Closed already', ...window(-7200000, -3600000) });
      await request(app).post(`/api/governance/proposals/${past.body.id}/votes`).set('Authorization', `Bearer ${aliceToken}`)
        .send({ choice: 'yes' }).expect(409);
    });
  });

  describe('end-to-end messages', () => {
    test('ciphertext passes through the server and opens only for the recipient', async () => {
      const aliceKeys = await e2e.generateKeyPair(webcrypto.subtle);
      const bobKeys = await e2e.generateKeyPair(webcrypto.subtle);
      await request(app).put('/api/e2e/public-key').set('Authorization', `Bearer ${aliceToken}`)
        .send({ publicKey: e2e.publicOnly(aliceKeys.publicJwk) }).expect(200);
      await request(app).put('/api/e2e/public-key').set('Authorization', `Bearer ${bobToken}`)
        .send({ publicKey: e2e.publicOnly(bobKeys.publicJwk) }).expect(200);

      // A private part is refused
      await request(app).put('/api/e2e/public-key').set('Authorization', `Bearer ${bobToken}`)
        .send({ publicKey: { ...e2e.publicOnly(bobKeys.publicJwk), d: 'secret' } }).expect(400);

      const env = await e2e.encryptMessage('the plan is ready', aliceKeys.privateKey, bobKeys.publicJwk, webcrypto.subtle);
      const sent = await request(app).post('/api/e2e/messages').set('Authorization', `Bearer ${aliceToken}`)
        .send({ recipient: bob.username, ciphertext: env.ciphertext, iv: env.iv });
      expect(sent.status).toBe(201);
      const stored = (await db.query('SELECT ciphertext FROM e2e_messages WHERE id = $1', [sent.body.id])).rows[0];
      expect(stored.ciphertext).not.toContain('plan');

      const inbox = await request(app).get('/api/e2e/messages?box=inbox').set('Authorization', `Bearer ${bobToken}`);
      const msg = inbox.body.messages.find((m) => m.id === sent.body.id);
      expect(msg.sender).toBe(alice.username);
      const bobPriv = await e2e.importPrivate(bobKeys.privateJwk, webcrypto.subtle);
      expect(await e2e.decryptMessage(msg, bobPriv, msg.senderPublicKey, webcrypto.subtle)).toBe('the plan is ready');

      const outbox = await request(app).get('/api/e2e/messages?box=sent').set('Authorization', `Bearer ${aliceToken}`);
      expect(outbox.body.messages.map((m) => m.id)).toContain(sent.body.id);

      await request(app).delete(`/api/e2e/messages/${sent.body.id}`).set('Authorization', `Bearer ${eveToken}`).expect(404);
      await request(app).delete(`/api/e2e/messages/${sent.body.id}`).set('Authorization', `Bearer ${bobToken}`).expect(200);
    });

    test('a message needs a registered key on both sides and a well-formed IV', async () => {
      await request(app).post('/api/e2e/messages').set('Authorization', `Bearer ${eveToken}`)
        .send({ recipient: bob.username, ciphertext: 'AAAA', iv: 'AAAAAAAAAAAAAAAA' }).expect(409);
      await request(app).post('/api/e2e/messages').set('Authorization', `Bearer ${aliceToken}`)
        .send({ recipient: bob.username, ciphertext: 'AAAA', iv: 'short' }).expect(400);
    });
  });

  describe('anchors', () => {
    test('a day anchors its public posts, and each post has a proof to that root', async () => {
      const hashes = ['one', 'two', 'three'].map((t) => sha(t));
      for (const [i, t] of ['one', 'two', 'three'].entries()) {
        await db.query(
          `INSERT INTO posts (user_id, content, content_hash, is_public, tags, created_at, updated_at)
           VALUES ($1, $2, $3, TRUE, '[]'::jsonb, $4::date + interval '12 hours', NOW())`,
          [alice.id, t, hashes[i], ANCHOR_DAY]
        );
      }
      await request(app).post('/api/anchors').set('Authorization', `Bearer ${aliceToken}`).send({ day: ANCHOR_DAY }).expect(403);
      const made = await request(app).post('/api/anchors').set('Authorization', `Bearer ${adminToken}`).send({ day: ANCHOR_DAY });
      expect(made.status).toBe(201);
      expect(made.body.leafCount).toBe(3);

      await request(app).post('/api/anchors').set('Authorization', `Bearer ${adminToken}`).send({ day: ANCHOR_DAY }).expect(409);

      const proof = await request(app).get(`/api/anchors/${ANCHOR_DAY}/proof?hash=${hashes[1]}`);
      expect(proof.status).toBe(200);
      expect(proof.body).toMatchObject({ valid: true, root: made.body.root });

      // The post is deleted, but the anchored leaves keep the proof working
      await db.query("DELETE FROM posts WHERE content = 'two' AND user_id = $1", [alice.id]);
      const after = await request(app).get(`/api/anchors/${ANCHOR_DAY}/proof?hash=${hashes[1]}`);
      expect(after.body.valid).toBe(true);

      await request(app).get(`/api/anchors/${ANCHOR_DAY}/proof?hash=${sha('not a post')}`).expect(404);
      const list = await request(app).get('/api/anchors');
      expect(list.body.anchors.map((a) => a.day)).toContain(ANCHOR_DAY);
    });
  });

  describe('ActivityPub (read-only)', () => {
    const base = 'https://social.test';
    let savedBase;
    beforeAll(() => { savedBase = process.env.APP_BASE_URL; process.env.APP_BASE_URL = base; });
    afterAll(() => { if (savedBase === undefined) delete process.env.APP_BASE_URL; else process.env.APP_BASE_URL = savedBase; });

    test('WebFinger, actor and outbox expose only public posts', async () => {
      const wf = await request(app).get(`/.well-known/webfinger?resource=acct:${alice.username}@social.test`);
      expect(wf.status).toBe(200);
      expect(wf.body.links[0].href).toBe(`${base}/users/${alice.username}`);
      await request(app).get(`/.well-known/webfinger?resource=acct:${alice.username}@elsewhere.test`).expect(404);

      await request(app).put('/api/account/profile').set('Authorization', `Bearer ${aliceToken}`)
        .send({ displayName: 'Alice' }).expect(200);
      const actor = await request(app).get(`/users/${alice.username}`);
      expect(actor.headers['content-type']).toMatch(/activity\+json/);
      expect(actor.body).toMatchObject({ type: 'Person', preferredUsername: alice.username, name: 'Alice' });
      expect(actor.body.publicKey).toBeUndefined();

      await request(app).post('/api/posts').set('Authorization', `Bearer ${aliceToken}`).send({ content: 'secret <b>draft</b>', isPublic: false }).expect(201);
      await request(app).post('/api/posts').set('Authorization', `Bearer ${aliceToken}`).send({ content: 'open & shared', isPublic: true }).expect(201);
      const outbox = await request(app).get(`/users/${alice.username}/outbox`);
      expect(outbox.body.type).toBe('OrderedCollection');
      const page = await request(app).get(`/users/${alice.username}/outbox?page=1`);
      const contents = page.body.orderedItems.map((i) => i.object.content).join(' ');
      expect(contents).toContain('open &amp; shared');
      expect(contents).not.toContain('secret');
    });
  });

  describe('PayPal', () => {
    const env = { PAYPAL_CLIENT_ID: 'feat-id', PAYPAL_CLIENT_SECRET: 'feat-secret', PAYPAL_WEBHOOK_ID: 'WH-feat', PAYPAL_MODE: 'sandbox' };
    let savedEnv;
    let fetchSpy;
    let captures;

    beforeEach(() => {
      savedEnv = {};
      for (const k of Object.keys(env)) { savedEnv[k] = process.env[k]; process.env[k] = env[k]; }
      captures = ['feat-CAP1'];
      fetchSpy = jest.spyOn(global, 'fetch').mockImplementation(async (url, opts = {}) => {
        const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
        if (url.endsWith('/v1/oauth2/token')) return json({ access_token: 'tok' });
        if (url.endsWith('/v2/checkout/orders') && opts.method === 'POST') {
          return json({ id: 'ORDER-FEAT', links: [{ rel: 'payer-action', href: 'https://paypal.test/approve' }] }, 201);
        }
        if (url.endsWith('/v2/checkout/orders/ORDER-FEAT') && (!opts.method || opts.method === 'GET')) {
          return json({ id: 'ORDER-FEAT', status: 'APPROVED', purchase_units: [{ custom_id: `${alice.id}|basic|30` }] });
        }
        if (url.endsWith('/v2/checkout/orders/ORDER-FEAT/capture')) {
          return json({ id: 'ORDER-FEAT', status: 'COMPLETED', purchase_units: [{ custom_id: `${alice.id}|basic|30`, payments: { captures: [{ id: captures[0] }] } }] });
        }
        if (url.endsWith('/v1/notifications/verify-webhook-signature')) {
          return json({ verification_status: 'SUCCESS' });
        }
        return json({ message: 'unexpected' }, 500);
      });
    });

    afterEach(() => {
      fetchSpy.mockRestore();
      for (const k of Object.keys(env)) { if (savedEnv[k] === undefined) delete process.env[k]; else process.env[k] = savedEnv[k]; }
    });

    test('an approved order is captured once and grants one period', async () => {
      const order = await request(app).post('/api/payments/paypal/orders').set('Authorization', `Bearer ${aliceToken}`)
        .send({ plan: 'basic', period: 'monthly' });
      expect(order.status).toBe(201);
      expect(order.body).toEqual({ orderId: 'ORDER-FEAT', approveUrl: 'https://paypal.test/approve' });

      const sentBody = JSON.parse(fetchSpy.mock.calls.find(([u, o]) => u.endsWith('/v2/checkout/orders') && o.method === 'POST')[1].body);
      expect(sentBody.purchase_units[0].amount).toEqual({ currency_code: 'USD', value: '9.99' });

      // Another user cannot capture this order
      await request(app).post('/api/payments/paypal/orders/ORDER-FEAT/capture').set('Authorization', `Bearer ${bobToken}`).expect(404);

      const first = await request(app).post('/api/payments/paypal/orders/ORDER-FEAT/capture').set('Authorization', `Bearer ${aliceToken}`);
      expect(first.body).toEqual({ status: 'COMPLETED', plan: 'basic', granted: true });
      const again = await request(app).post('/api/payments/paypal/orders/ORDER-FEAT/capture').set('Authorization', `Bearer ${aliceToken}`);
      expect(again.body.granted).toBe(false);

      const periods = await db.query(
        'SELECT COUNT(*)::int AS n FROM subscriptions WHERE user_id = $1 AND stripe_subscription_id IS NULL', [alice.id]
      );
      expect(periods.rows[0].n).toBe(1);
    });

    test('the webhook grants the same capture only once, and a new capture grants again', async () => {
      const event = (id) => ({ event_type: 'PAYMENT.CAPTURE.COMPLETED', resource: { id, custom_id: `${alice.id}|basic|365` } });
      const hook = (body) => request(app).post('/api/payments/paypal/webhook').set('Content-Type', 'application/json')
        .set('paypal-auth-algo', 'x').send(body);
      expect((await hook(event('feat-HOOK1'))).status).toBe(200);
      expect((await hook(event('feat-HOOK1'))).status).toBe(200);
      const n = (await db.query(
        "SELECT COUNT(*)::int AS n FROM subscriptions WHERE user_id = $1 AND stripe_subscription_id IS NULL", [alice.id]
      )).rows[0].n;
      expect(n).toBe(2);
    });

    test('a webhook PayPal does not verify is refused', async () => {
      fetchSpy.mockImplementation(async (url) => (url.endsWith('/v1/oauth2/token')
        ? new Response(JSON.stringify({ access_token: 'tok' }), { status: 200 })
        : new Response(JSON.stringify({ verification_status: 'FAILURE' }), { status: 200 })));
      await request(app).post('/api/payments/paypal/webhook').send({ event_type: 'PAYMENT.CAPTURE.COMPLETED', resource: {} }).expect(400);
    });

    test('without credentials PayPal says it is not configured', async () => {
      delete process.env.PAYPAL_CLIENT_ID;
      await request(app).post('/api/payments/paypal/orders').set('Authorization', `Bearer ${aliceToken}`)
        .send({ plan: 'basic', period: 'monthly' }).expect(503);
    });
  });

  describe('Paddle', () => {
    const env = { PADDLE_API_KEY: 'feat-key', PADDLE_WEBHOOK_SECRET: 'feat-whsec', PADDLE_PRICE_BASIC_MONTHLY: 'pri_feat_basic_m', PADDLE_ENV: 'sandbox' };
    let savedEnv;
    let fetchSpy;

    beforeEach(() => {
      savedEnv = {};
      for (const k of Object.keys(env)) { savedEnv[k] = process.env[k]; process.env[k] = env[k]; }
      fetchSpy = jest.spyOn(global, 'fetch').mockImplementation(async () => new Response(
        JSON.stringify({ data: { id: 'txn_feat_1', checkout: { url: 'https://checkout.paddle.test/txn_feat_1' } } }),
        { status: 201, headers: { 'Content-Type': 'application/json' } }
      ));
    });

    afterEach(() => {
      fetchSpy.mockRestore();
      for (const k of Object.keys(env)) { if (savedEnv[k] === undefined) delete process.env[k]; else process.env[k] = savedEnv[k]; }
    });

    const signed = (body, secret = 'feat-whsec') => {
      const ts = String(Math.floor(Date.now() / 1000));
      const h1 = crypto.createHmac('sha256', secret).update(`${ts}:${body}`).digest('hex');
      return `ts=${ts};h1=${h1}`;
    };

    test('checkout creates a transaction that carries the buyer and period', async () => {
      const res = await request(app).post('/api/payments/paddle/checkout').set('Authorization', `Bearer ${aliceToken}`)
        .send({ plan: 'basic', period: 'monthly' });
      expect(res.status).toBe(201);
      expect(res.body).toEqual({ transactionId: 'txn_feat_1', checkoutUrl: 'https://checkout.paddle.test/txn_feat_1' });
      const sent = JSON.parse(fetchSpy.mock.calls[0][1].body);
      expect(sent.items).toEqual([{ price_id: 'pri_feat_basic_m', quantity: 1 }]);
      expect(sent.custom_data).toEqual({ userId: alice.id, plan: 'basic', periodDays: 30 });
    });

    test('a completed transaction grants once, and a bad signature is refused', async () => {
      const body = JSON.stringify({ event_type: 'transaction.completed', data: { id: 'feat-txn-9', custom_data: { userId: bob.id, plan: 'basic', periodDays: 30 } } });
      await request(app).post('/api/payments/paddle/webhook').set('Content-Type', 'application/json')
        .set('Paddle-Signature', signed(body, 'wrong')).send(body).expect(400);

      for (let i = 0; i < 2; i++) {
        await request(app).post('/api/payments/paddle/webhook').set('Content-Type', 'application/json')
          .set('Paddle-Signature', signed(body)).send(body).expect(200);
      }
      const n = (await db.query(
        "SELECT COUNT(*)::int AS n FROM subscriptions WHERE user_id = $1 AND stripe_subscription_id IS NULL", [bob.id]
      )).rows[0].n;
      expect(n).toBe(1);
    });
  });
});
