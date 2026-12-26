/**
 * Verifiable credentials (W3C VC data model 2.0) signed by the platform.
 *
 * The platform has one Ed25519 issuer key, a did:key created on first use. Its private key
 * is stored encrypted at rest. A credential carries a DataIntegrityProof with the
 * `eddsa-jcs-2022` cryptosuite: the proof is an Ed25519 signature over the JSON Canonical
 * form of the credential without its proof. Verification needs only the credential and
 * the issuer's did:key, so no server call is required.
 *
 * Canonicalisation: keys sorted recursively, no insignificant whitespace (the JCS rules
 * for the value types used here: strings, booleans, integers, null, arrays, objects).
 */

const crypto = require('crypto');
const { encrypt, decrypt } = require('./secretBox');
const { generateDidKeyPair, signWithPrivateKey, verifyWithDid, base58btcEncode, base58btcDecode } = require('./did');

const CONTEXT = 'https://www.w3.org/ns/credentials/v2';
const CRYPTOSUITE = 'eddsa-jcs-2022';

function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

/** The platform issuer, created on first use. Race-safe: concurrent first calls agree on one key. */
async function getIssuer(db) {
  let row = (await db.query("SELECT did, private_key_encrypted FROM platform_keys WHERE name = 'issuer'")).rows[0];
  if (!row) {
    const { did, privateKeyDer } = generateDidKeyPair();
    await db.query(
      `INSERT INTO platform_keys (name, did, private_key_encrypted) VALUES ('issuer', $1, $2)
       ON CONFLICT (name) DO NOTHING`,
      [did, encrypt(privateKeyDer)]
    );
    row = (await db.query("SELECT did, private_key_encrypted FROM platform_keys WHERE name = 'issuer'")).rows[0];
  }
  return { did: row.did, privateKeyDer: decrypt(row.private_key_encrypted) };
}

function proofFor(issuerDid, signature) {
  return {
    type: 'DataIntegrityProof',
    cryptosuite: CRYPTOSUITE,
    verificationMethod: `${issuerDid}#${issuerDid.slice('did:key:'.length)}`,
    proofPurpose: 'assertionMethod',
    proofValue: 'z' + base58btcEncode(signature)
  };
}

/**
 * Issues a PlanCredential about a subject DID.
 * @returns {Promise<object>} the signed credential
 */
async function issuePlanCredential(db, { subjectDid, plan, status, issuedAt = new Date() }) {
  const issuer = await getIssuer(db);
  const unsigned = {
    '@context': [CONTEXT],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', 'PlanCredential'],
    issuer: issuer.did,
    validFrom: issuedAt.toISOString(),
    credentialSubject: { id: subjectDid, plan, status: status || null }
  };
  const signature = signWithPrivateKey(issuer.privateKeyDer, Buffer.from(canonicalize(unsigned), 'utf8'));
  return { ...unsigned, proof: proofFor(issuer.did, signature) };
}

/**
 * Checks a credential against its own proof. Does not check whether the issuer is trusted
 * or whether the credential is still current; the caller decides that.
 * @returns {{valid: boolean, reason?: string, issuer?: string, subject?: string}}
 */
function verifyCredential(credential) {
  if (!credential || typeof credential !== 'object' || Array.isArray(credential)) {
    return { valid: false, reason: 'not an object' };
  }
  const { proof, ...unsigned } = credential;
  if (!proof || proof.type !== 'DataIntegrityProof' || proof.cryptosuite !== CRYPTOSUITE) {
    return { valid: false, reason: 'unsupported proof' };
  }
  if (!Array.isArray(credential.type) || !credential.type.includes('VerifiableCredential')) {
    return { valid: false, reason: 'not a verifiable credential' };
  }
  const issuer = unsigned.issuer;
  if (typeof issuer !== 'string' || proof.verificationMethod !== `${issuer}#${issuer.slice('did:key:'.length)}`) {
    return { valid: false, reason: 'verification method does not belong to the issuer' };
  }
  if (typeof proof.proofValue !== 'string' || !proof.proofValue.startsWith('z')) {
    return { valid: false, reason: 'malformed proof value' };
  }
  let signature;
  try {
    signature = base58btcDecode(proof.proofValue.slice(1));
  } catch {
    return { valid: false, reason: 'malformed proof value' };
  }
  let ok = false;
  try {
    ok = verifyWithDid(issuer, Buffer.from(canonicalize(unsigned), 'utf8'), signature);
  } catch {
    return { valid: false, reason: 'unusable issuer key' };
  }
  if (!ok) return { valid: false, reason: 'signature does not match' };
  return { valid: true, issuer, subject: unsigned.credentialSubject && unsigned.credentialSubject.id };
}

module.exports = { canonicalize, getIssuer, issuePlanCredential, verifyCredential };
