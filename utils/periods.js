/**
 * Grants a one-time paid period (monthly or annual) from a card-style provider such as PayPal
 * or Paddle. Periods stack like crypto periods: a purchase made while a period is running
 * extends it. Subscription rows without a Stripe id are periods.
 *
 * The provider event is recorded in payment_events in the same statement as the grant, so a
 * retried webhook or a repeated capture cannot grant twice, and a grant cannot be recorded
 * without its event.
 *
 * @returns {Promise<boolean>} true if this call granted the period, false if it was already granted
 */
async function grantPeriod(db, { userId, plan, periodDays, provider, ref }) {
  const result = await db.query(
    `WITH ev AS (
       INSERT INTO payment_events (provider, ref) VALUES ($1, $2)
       ON CONFLICT (provider, ref) DO NOTHING
       RETURNING 1
     )
     INSERT INTO subscriptions (user_id, plan, status, stripe_subscription_id, period_end, created_at, updated_at)
     SELECT $3, $4, 'active', NULL,
       GREATEST(
         COALESCE((SELECT MAX(period_end) FROM subscriptions
                   WHERE user_id = $3 AND stripe_subscription_id IS NULL), NOW()),
         NOW()
       ) + ($5 || ' days')::interval,
       NOW(), NOW()
     FROM ev
     RETURNING id`,
    [provider, ref, userId, plan, String(periodDays)]
  );
  return result.rows.length === 1;
}

module.exports = { grantPeriod };
