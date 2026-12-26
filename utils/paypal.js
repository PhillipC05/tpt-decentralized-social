/**
 * PayPal REST API (Orders v2 and webhook verification). Configured by PAYPAL_CLIENT_ID,
 * PAYPAL_CLIENT_SECRET, PAYPAL_WEBHOOK_ID and PAYPAL_MODE (sandbox, the default, or live).
 * Requests go through fetch, which tests can stub.
 */

const BASE_URLS = {
  sandbox: 'https://api-m.sandbox.paypal.com',
  live: 'https://api-m.paypal.com'
};

function readPaypalConfig(env = process.env) {
  if (!env.PAYPAL_CLIENT_ID || !env.PAYPAL_CLIENT_SECRET) return null;
  const mode = env.PAYPAL_MODE === 'live' ? 'live' : 'sandbox';
  return {
    clientId: env.PAYPAL_CLIENT_ID,
    clientSecret: env.PAYPAL_CLIENT_SECRET,
    webhookId: env.PAYPAL_WEBHOOK_ID || null,
    baseUrl: BASE_URLS[mode]
  };
}

async function paypalRequest(config, path, { method = 'GET', body, headers = {} } = {}) {
  const res = await fetch(config.baseUrl + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(15000)
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(`PayPal ${method} ${path} failed with HTTP ${res.status}`);
    err.status = res.status;
    err.details = json;
    throw err;
  }
  return json;
}

async function accessToken(config) {
  const basic = Buffer.from(`${config.clientId}:${config.clientSecret}`).toString('base64');
  const res = await fetch(config.baseUrl + '/v1/oauth2/token', {
    method: 'POST',
    headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=client_credentials',
    signal: AbortSignal.timeout(15000)
  });
  if (!res.ok) throw new Error(`PayPal token request failed with HTTP ${res.status}`);
  return (await res.json()).access_token;
}

/** Creates an order for one period and returns its id and the buyer's approval link. */
async function createOrder(config, { referenceId, customId, amountUsd, returnUrl, cancelUrl, description }) {
  const token = await accessToken(config);
  const order = await paypalRequest(config, '/v2/checkout/orders', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'PayPal-Request-Id': referenceId },
    body: {
      intent: 'CAPTURE',
      purchase_units: [{
        reference_id: referenceId,
        custom_id: customId,
        description,
        amount: { currency_code: 'USD', value: amountUsd }
      }],
      application_context: { return_url: returnUrl, cancel_url: cancelUrl, user_action: 'PAY_NOW' }
    }
  });
  const approve = (order.links || []).find((l) => l.rel === 'payer-action' || l.rel === 'approve');
  return { orderId: order.id, approveUrl: approve ? approve.href : null };
}

/** Reads an order as PayPal stores it (status, custom_id, captures). */
async function getOrder(config, orderId) {
  const token = await accessToken(config);
  return paypalRequest(config, `/v2/checkout/orders/${encodeURIComponent(orderId)}`, {
    headers: { Authorization: `Bearer ${token}` }
  });
}

/** Captures an approved order. Returns the order as PayPal reports it. */
async function captureOrder(config, orderId) {
  const token = await accessToken(config);
  return paypalRequest(config, `/v2/checkout/orders/${encodeURIComponent(orderId)}/capture`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'PayPal-Request-Id': `capture-${orderId}` },
    body: {}
  });
}

/** Asks PayPal whether a webhook really came from PayPal for this webhook id. */
async function verifyWebhook(config, headers, event) {
  if (!config.webhookId) return false;
  const token = await accessToken(config);
  const result = await paypalRequest(config, '/v1/notifications/verify-webhook-signature', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: {
      auth_algo: headers['paypal-auth-algo'],
      cert_url: headers['paypal-cert-url'],
      transmission_id: headers['paypal-transmission-id'],
      transmission_sig: headers['paypal-transmission-sig'],
      transmission_time: headers['paypal-transmission-time'],
      webhook_id: config.webhookId,
      webhook_event: event
    }
  });
  return result.verification_status === 'SUCCESS';
}

module.exports = { readPaypalConfig, createOrder, getOrder, captureOrder, verifyWebhook };
