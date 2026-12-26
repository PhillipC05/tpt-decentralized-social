/**
 * Shared rules for one-time paid periods bought through PayPal or Paddle.
 * A PayPal custom_id or Paddle custom_data names the user, plan and period, so a grant
 * always goes to the account that started the purchase.
 */

const PERIOD_DAYS = { monthly: 30, annual: 365 };
const SELF_SERVE_PLANS = ['basic', 'pro'];

/** "userId|plan|days" (PayPal custom_id) -> {userId, plan, periodDays}, or null if malformed */
function parseCustomId(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('|');
  if (parts.length !== 3) return null;
  return parseCustom({ userId: parts[0], plan: parts[1], periodDays: parts[2] });
}

/** {userId, plan, periodDays} from an object (Paddle custom_data) -> validated, or null */
function parseCustom(obj) {
  if (!obj || typeof obj !== 'object') return null;
  const userId = Number(obj.userId);
  const periodDays = Number(obj.periodDays);
  if (!Number.isInteger(userId) || userId <= 0) return null;
  if (!SELF_SERVE_PLANS.includes(obj.plan)) return null;
  if (!Object.values(PERIOD_DAYS).includes(periodDays)) return null;
  return { userId, plan: obj.plan, periodDays };
}

module.exports = { PERIOD_DAYS, SELF_SERVE_PLANS, parseCustomId, parseCustom };
