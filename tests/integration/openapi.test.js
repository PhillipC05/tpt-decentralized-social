/**
 * API documentation tests
 * Keeps docs/openapi.json honest: every documented operation must be routed by the app.
 */

const request = require('supertest');
const app = require('../../app');
const { db, createTables } = require('../../config/database');
const spec = require('../../docs/openapi.json');

const METHODS = ['get', 'post', 'put', 'patch', 'delete'];

// Some public routes read the database, so the suite needs a connection like the other integration suites
beforeAll(async () => {
  await db.connect();
  await createTables();
});

afterAll(async () => {
  await db.end();
});

function operations() {
  const list = [];
  for (const [path, item] of Object.entries(spec.paths)) {
    for (const method of METHODS) {
      if (item[method]) list.push({ path, method, operation: item[method] });
    }
  }
  return list;
}

describe('OpenAPI document', () => {
  test('is served by the API', async () => {
    const res = await request(app).get('/api/openapi.json').expect(200);
    expect(res.body.openapi).toMatch(/^3\.0\./);
    expect(res.body.paths).toHaveProperty('/api/auth/login');
  });

  test('every operation has a summary and at least one response', () => {
    for (const { path, method, operation } of operations()) {
      expect({ where: `${method.toUpperCase()} ${path}`, summary: !!operation.summary }).toEqual({
        where: `${method.toUpperCase()} ${path}`,
        summary: true
      });
      expect(Object.keys(operation.responses).length).toBeGreaterThan(0);
    }
  });

  test('every documented operation is routed (not a 404)', async () => {
    for (const { path, method } of operations()) {
      const res = await request(app)[method](path);
      // A handler's own 404 is JSON; Express's "no route" 404 is HTML. Only the latter means unrouted.
      const unrouted = res.status === 404 && !/json/.test(res.headers['content-type'] || '');
      expect({ route: `${method.toUpperCase()} ${path}`, unrouted }).toEqual({ route: `${method.toUpperCase()} ${path}`, unrouted: false });
    }
  });

  test('protected operations declare bearer auth', () => {
    for (const { path, method, operation } of operations()) {
      // The Stripe webhook is authenticated by its signature, not a bearer token
      if (path === '/api/payments/webhook' || path.endsWith('/webhook')) continue;
      // Public (no account) and ActivityPub operations declare security: []
      if (operation.security && operation.security.length === 0) continue;
      if (path.startsWith('/api/posts') || path.startsWith('/api/admin') || path.startsWith('/api/auth/mfa')
        || path.startsWith('/api/payments') || path.startsWith('/api/account') || path === '/api/auth/logout' || path === '/api/auth/me') {
        expect({ where: `${method.toUpperCase()} ${path}`, security: operation.security })
          .toEqual({ where: `${method.toUpperCase()} ${path}`, security: [{ bearerAuth: [] }] });
      }
    }
  });
});
