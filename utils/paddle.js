/**
 * Paddle Billing API client and webhook signature check.
 *
 * Configured by PADDLE_API_KEY, PADDLE_WEBHOOK_SECRET, PADDLE_ENV (sandbox, the default, or
 * production) and one price id per plan and period: PADDLE_PRICE_BASIC_MONTHLY,
 * PADDLE_PRICE_BASIC_ANNUAL, PADDLE_PRICE_PRO_MONTHLY, PADDLE_PRICE_PRO_ANNUAL.
 */

const crypto = require('crypto');

const BASE_URLS = {
  sandbox: 'https://sandbox-api.paddle.com',
  production: 'https://api.paddle.com'
};

// Webhooks older than this are refused, to limit replay
const TOLERANCE_SECONDS = 300;

function readPaddleConfig(env = process.env) {
  if (!env.PADDLE_API_KEY) return null;
  return {
    apiKey: env.PADDLE_API_KEY,
    webhookSecret: env.PADDLE_WEBHOOK_SECRET || null,
    baseUrl: BASE_URLS[env.PADDLE_ENV === 'production' ? 'production' : 'sandbox'],
    prices: {
      'basic:monthly': env.PADDLE_PRICE_BASIC_MONTHLY || null,
      'basic:annual': env.PADDLE_PRICE_BASIC_ANNUAL || null,
      'pro:monthly': env.PADDLE_PRICE_PRO_MONTHLY || null,
      'pro:annual': env.PADDLE_PRICE_PRO_ANNUAL || null
    }
  };
}

/** Creates a transaction for one price and returns its id and hosted checkout URL (null if Paddle did not return one). */
async function createTransaction(config, { priceId, customData }) {
  const res = await fetch(config.baseUrl + '/transactions', {
    method: 'POST',
    headers: { Authorization: `Bearer ${config.apiKey}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      items: [{ price_id: priceId, quantity: 1 }],
      custom_data: customData,
      collection_mode: 'automatic'
    }),
    signal: AbortSignal.timeout(15000)
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(`Paddle transaction request failed with HTTP ${res.status}`);
    err.status = res.status;
    err.details = json;
    throw err;
  }
  return {
    transactionId: json.data.id,
    checkoutUrl: (json.data.checkout && json.data.checkout.url) || null
  };
}

/**
 * Checks a Paddle-Signature header ("ts=<unix>;h1=<hex>") against the raw request body.
 * @returns {boolean}
 */
function verifyWebhookSignature(secret, rawBody, header, nowMs = Date.now()) {
  if (!secret || typeof header !== 'string') return false;
  const parts = Object.fromEntries(header.split(';').map((p) => p.split('=')));
  const ts = parts.ts;
  const h1 = parts.h1;
  if (!ts || !h1 || !/^\d+$/.test(ts) || !/^[0-9a-f]+$/i.test(h1)) return false;
  if (Math.abs(nowMs / 1000 - Number(ts)) > TOLERANCE_SECONDS) return false;
  const expected = crypto.createHmac('sha256', secret).update(`${ts}:`).update(rawBody).digest();
  const given = Buffer.from(h1, 'hex');
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

module.exports = { readPaddleConfig, createTransaction, verifyWebhookSignature };
