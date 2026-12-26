/**
 * PayPal one-time periods. Buyers approve an order on PayPal, we capture it, and the period is
 * granted once (utils/periods.js). The webhook is a second route to the same grant, keyed by
 * the capture id, so whichever arrives first wins and the other changes nothing.
 */

const crypto = require('crypto');
const express = require('express');
const { authenticate } = require('../utils/auth');
const { db } = require('../config/database');
const { usdPriceFor } = require('../utils/plans');
const { grantPeriod } = require('../utils/periods');
const { PERIOD_DAYS, SELF_SERVE_PLANS, parseCustomId } = require('../utils/paidPeriods');
const paypal = require('../utils/paypal');

const router = express.Router();
const ORDER_ID_RE = /^[A-Za-z0-9-]{1,64}$/;

function appUrl(path) {
  return (process.env.APP_BASE_URL || 'http://localhost:3000').replace(/\/$/, '') + path;
}

// POST /api/payments/paypal/orders  body: { plan: 'basic'|'pro', period: 'monthly'|'annual' }
router.post('/orders', authenticate, async (req, res) => {
  const { plan, period } = req.body || {};
  if (!SELF_SERVE_PLANS.includes(plan)) {
    return res.status(400).json({ error: 'Choose a plan that can be paid with PayPal: basic or pro' });
  }
  if (!Object.prototype.hasOwnProperty.call(PERIOD_DAYS, period)) {
    return res.status(400).json({ error: 'period must be monthly or annual' });
  }
  const config = paypal.readPaypalConfig();
  if (!config) return res.status(503).json({ error: 'PayPal payments are not configured' });

  try {
    const order = await paypal.createOrder(config, {
      referenceId: crypto.randomUUID(),
      customId: `${req.user.userId}|${plan}|${PERIOD_DAYS[period]}`,
      amountUsd: usdPriceFor(plan, period),
      returnUrl: appUrl('/dashboard?paypal=approved'),
      cancelUrl: appUrl('/dashboard?paypal=cancelled'),
      description: `${plan} plan, ${period}`
    });
    return res.status(201).json(order);
  } catch (err) {
    console.error('PayPal order failed:', err.message);
    return res.status(502).json({ error: 'Could not start the PayPal purchase' });
  }
});

// POST /api/payments/paypal/orders/:id/capture
// Checks that the order was started by the caller before capturing it.
router.post('/orders/:id/capture', authenticate, async (req, res) => {
  if (!ORDER_ID_RE.test(req.params.id)) return res.status(400).json({ error: 'Invalid order id' });
  const config = paypal.readPaypalConfig();
  if (!config) return res.status(503).json({ error: 'PayPal payments are not configured' });

  try {
    let order = await paypal.getOrder(config, req.params.id);
    const custom = parseCustomId((order.purchase_units || [])[0] && order.purchase_units[0].custom_id);
    if (!custom || custom.userId !== req.user.userId) {
      return res.status(404).json({ error: 'Purchase not found' });
    }
    if (order.status !== 'COMPLETED') {
      order = await paypal.captureOrder(config, req.params.id);
    }
    const capture = ((order.purchase_units || [])[0].payments || {}).captures;
    if (order.status !== 'COMPLETED' || !capture || capture.length === 0) {
      return res.status(409).json({ error: 'The order is not completed' });
    }
    const granted = await grantPeriod(db, {
      ...custom, provider: 'paypal', ref: `capture:${capture[0].id}`
    });
    return res.status(200).json({ status: 'COMPLETED', plan: custom.plan, granted });
  } catch (err) {
    if (err.status === 404) return res.status(404).json({ error: 'Purchase not found' });
    console.error('PayPal capture failed:', err.message);
    return res.status(502).json({ error: 'Could not capture the PayPal purchase' });
  }
});

// POST /api/payments/paypal/webhook (JSON body; signature checked with PayPal)
async function handlePaypalWebhook(req, res) {
  const config = paypal.readPaypalConfig();
  if (!config || !config.webhookId) return res.status(503).json({ error: 'Webhooks are not configured' });
  try {
    if (!(await paypal.verifyWebhook(config, req.headers, req.body))) {
      return res.status(400).json({ error: 'Invalid signature' });
    }
    const event = req.body || {};
    if (event.event_type === 'PAYMENT.CAPTURE.COMPLETED' && event.resource) {
      const custom = parseCustomId(event.resource.custom_id);
      if (custom) {
        await grantPeriod(db, { ...custom, provider: 'paypal', ref: `capture:${event.resource.id}` });
      }
    }
    return res.status(200).json({ received: true });
  } catch (err) {
    console.error('PayPal webhook failed:', err.message);
    return res.status(500).json({ error: 'Webhook processing failed' });
  }
}

module.exports = { router, handlePaypalWebhook };
