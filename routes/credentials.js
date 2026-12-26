/**
 * Verifiable credentials API.
 *   GET  /api/credentials/issuer  - the platform's issuer DID document (public)
 *   GET  /api/credentials/plan    - a PlanCredential about the caller's DID (signed by the platform)
 *   POST /api/credentials/verify  - checks any credential against its proof (public, no account needed)
 */

const express = require('express');
const { db } = require('../config/database');
const { authenticate } = require('../utils/auth');
const { currentPlan } = require('../utils/plans');
const { generateDidKeyPair, didDocument } = require('../utils/did');
const { getIssuer, issuePlanCredential, verifyCredential } = require('../utils/credentials');

const router = express.Router();

/** The caller's DID, created on first use (same rule as GET /api/account/did). */
async function ensureUserDid(userId) {
  const row = (await db.query('SELECT did FROM users WHERE id = $1', [userId])).rows[0];
  if (row && row.did) return row.did;
  const { did, privateKeyDer } = generateDidKeyPair();
  const { encrypt } = require('../utils/secretBox');
  await db.query(
    'UPDATE users SET did = $2, did_private_key_encrypted = $3 WHERE id = $1 AND did IS NULL',
    [userId, did, encrypt(privateKeyDer)]
  );
  return (await db.query('SELECT did FROM users WHERE id = $1', [userId])).rows[0].did;
}

router.get('/issuer', async (req, res) => {
  try {
    const issuer = await getIssuer(db);
    return res.status(200).json({ issuer: issuer.did, didDocument: didDocument(issuer.did) });
  } catch (err) {
    console.error('Failed to load issuer:', err);
    return res.status(500).json({ error: 'Failed to load issuer' });
  }
});

router.get('/plan', authenticate, async (req, res) => {
  try {
    const did = await ensureUserDid(req.user.userId);
    const { plan, status } = await currentPlan(req.user.userId);
    const credential = await issuePlanCredential(db, { subjectDid: did, plan, status });
    return res.status(200).json(credential);
  } catch (err) {
    console.error('Failed to issue credential:', err);
    return res.status(500).json({ error: 'Failed to issue credential' });
  }
});

router.post('/verify', async (req, res) => {
  try {
    const result = verifyCredential(req.body);
    const issuer = await getIssuer(db);
    // "trusted" means issued by this platform's own key; the signature check alone says only
    // that the holder of that issuer key signed it.
    return res.status(200).json({ ...result, trusted: result.valid && result.issuer === issuer.did });
  } catch (err) {
    console.error('Failed to verify credential:', err);
    return res.status(500).json({ error: 'Failed to verify credential' });
  }
});

module.exports = router;
