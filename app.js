/**
 * Express application (no side effects: does not connect to the database or listen).
 * server.js wires this to an HTTP server; tests import it directly.
 */

const express = require('express');
const path = require('path');
const authRoutes = require('./routes/auth');
const postsRoutes = require('./routes/posts');
const adminRoutes = require('./routes/admin');
const accountRoutes = require('./routes/account');
const { router: paymentsRoutes, handleWebhook } = require('./routes/payments');
const { router: paypalRoutes, handlePaypalWebhook } = require('./routes/paypal');
const { router: paddleRoutes, handlePaddleWebhook } = require('./routes/paddle');
const credentialsRoutes = require('./routes/credentials');
const governanceRoutes = require('./routes/governance');
const e2eRoutes = require('./routes/e2e');
const anchorRoutes = require('./routes/anchors');
const activityPubRoutes = require('./routes/activitypub');
const { corsHeaders } = require('./utils/auth');

const app = express();

app.disable('x-powered-by');

// CORS + preflight
app.use((req, res, next) => {
  corsHeaders(res);
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
});

// Stripe webhook: the signature covers the exact raw bytes, so this must run
// before express.json() parses the body.
app.post('/api/payments/webhook', express.raw({ type: 'application/json' }), handleWebhook);
// Paddle signs the exact raw bytes too
app.post('/api/payments/paddle/webhook', express.raw({ type: '*/*' }), handlePaddleWebhook);

// JSON body parsing
app.use(express.json());

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/posts', postsRoutes);
app.use('/api/admin', adminRoutes);
// Provider routes come before the Stripe router, which applies its own middleware to /api/payments
app.use('/api/payments/paypal', paypalRoutes);
app.post('/api/payments/paypal/webhook', handlePaypalWebhook);
app.use('/api/payments/paddle', paddleRoutes);
app.use('/api/payments', paymentsRoutes);
app.use('/api/credentials', credentialsRoutes);
app.use('/api/governance', governanceRoutes);
app.use('/api/e2e', e2eRoutes);
app.use('/api/anchors', anchorRoutes);
// ActivityPub (read-only) lives at the site root, as the protocol expects
app.use(activityPubRoutes);
app.use('/api/account', accountRoutes);

// Machine-readable API description (see docs/openapi.json)
const openapiSpec = require('./docs/openapi.json');
app.get('/api/openapi.json', (req, res) => res.status(200).json(openapiSpec));

// Malformed JSON and other body-parser errors
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON' });
  }
  next(err);
});

// Static assets and HTML pages (same layout the original server served)
app.use('/static', express.static(path.join(__dirname, 'static')));
app.use(express.static(path.join(__dirname, 'views'), { extensions: ['html'] }));

// Final error handler
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

module.exports = app;
