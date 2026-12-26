/**
 * Paddle one-time periods. The checkout creates a transaction carrying the user, plan and
 * period as custom_data. The period is granted when Paddle reports the transaction completed,
 * once per transaction (utils/periods.js).
 */

const express = require('express');
const { authenticate } = require('../utils/auth');
const { db } = require('../config/database');
const { grantPeriod } = require('../utils/periods');
const { PERIOD_DAYS, SELF_SERVE_PLANS, parseCustom } = require('../utils/paidPeriods');
const paddle = require('../utils/paddle');

const router = express.Router();

// POST /api/payments/paddle/checkout  body: { plan, period }
router.post('/checkout', authenticate, async (req, res) => {
  const { plan, period } = req.body || {};
  if (!SELF_SERVE_PLANS.includes(plan)) {
    return res.status(400).json({ error: 'Choose a plan that can be paid with Paddle: basic or pro' });
  }
  if (!Object.prototype.hasOwnProperty.call(PERIOD_DAYS, period)) {
    return res.status(400).json({ error: 'period must be monthly or annual' });
  }
  const config = paddle.readPaddleConfig();
  const priceId = config && config.prices[`${plan}:${period}`];
  if (!priceId) return res.status(503).json({ error: 'Paddle payments are not configured' });

  try {
    const txn = await paddle.createTransaction(config, {
      priceId,
      customData: { userId: req.user.userId, plan, periodDays: PERIOD_DAYS[period] }
    });
    return res.status(201).json(txn);
  } catch (err) {
    console.error('Paddle checkout failed:', err.message);
    return res.status(502).json({ error: 'Could not start the Paddle purchase' });
  }
});

// POST /api/payments/paddle/webhook - raw body, mounted before express.json() in app.js
async function handlePaddleWebhook(req, res) {
  const config = paddle.readPaddleConfig();
  if (!config || !config.webhookSecret) return res.status(503).json({ error: 'Webhooks are not configured' });
  const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.from('');
  if (!paddle.verifyWebhookSignature(config.webhookSecret, raw, req.get('Paddle-Signature'))) {
    return res.status(400).json({ error: 'Invalid signature' });
  }
  let event;
  try {
    event = JSON.parse(raw.toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'Invalid JSON' });
  }
  try {
    if (event.event_type === 'transaction.completed' && event.data && event.data.id) {
      const custom = parseCustom(event.data.custom_data);
      if (custom) {
        await grantPeriod(db, { ...custom, provider: 'paddle', ref: `transaction:${event.data.id}` });
      }
    }
    return res.status(200).json({ received: true });
  } catch (err) {
    console.error('Paddle webhook failed:', err.message);
    return res.status(500).json({ error: 'Webhook processing failed' });
  }
}

module.exports = { router, handlePaddleWebhook };
