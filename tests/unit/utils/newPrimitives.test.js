const crypto = require('crypto');
const { merkleRoot, merkleProof, verifyProof } = require('../../../utils/merkle');
const { canonicalize, verifyCredential } = require('../../../utils/credentials');
const { heuristicTags, suggestTags } = require('../../../utils/tags');
const { parseCustomId, parseCustom } = require('../../../utils/paidPeriods');
const { usdPriceFor } = require('../../../utils/plans');
const { verifyWebhookSignature } = require('../../../utils/paddle');
const { generateDidKeyPair, signWithPrivateKey, verifyWithDid } = require('../../../utils/did');

const h = (t) => crypto.createHash('sha256').update(t).digest('hex');

describe('Merkle anchors', () => {
  test('every leaf of trees with 1 to 9 leaves has a valid proof to the same root', () => {
    for (let n = 1; n <= 9; n++) {
      const leaves = Array.from({ length: n }, (_, i) => h(String(i)));
      const root = merkleRoot(leaves);
      for (const leaf of leaves) {
        const proof = merkleProof(leaves, leaf);
        expect(proof.root).toBe(root);
        expect(verifyProof(proof)).toBe(true);
      }
    }
  });

  test('the root does not depend on order or duplicates', () => {
    const a = [h('x'), h('y'), h('z')];
    expect(merkleRoot(a)).toBe(merkleRoot([h('z'), h('x'), h('y'), h('x')]));
  });

  test('a proof for a different leaf or a changed step fails', () => {
    const leaves = [h('a'), h('b'), h('c')];
    const proof = merkleProof(leaves, h('b'));
    expect(verifyProof({ ...proof, leaf: h('nope') })).toBe(false);
    expect(verifyProof({ ...proof, steps: [{ hash: h('evil'), side: 'left' }, ...proof.steps.slice(1)] })).toBe(false);
  });

  test('empty input and malformed leaves are handled', () => {
    expect(merkleRoot([])).toBeNull();
    expect(() => merkleRoot(['not-hex'])).toThrow(TypeError);
    expect(merkleProof([h('a')], h('b'))).toBeNull();
  });
});

describe('credentials', () => {
  test('canonical form sorts keys at every level', () => {
    expect(canonicalize({ b: [1, 'x', { d: null, c: true }], a: 'q' })).toBe('{"a":"q","b":[1,"x",{"c":true,"d":null}]}');
  });

  test('a credential signed with a DID key verifies, and a wrong issuer key does not', () => {
    const issuer = generateDidKeyPair();
    const other = generateDidKeyPair();
    const unsigned = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'PlanCredential'],
      issuer: issuer.did,
      credentialSubject: { id: other.did, plan: 'pro' }
    };
    const sig = signWithPrivateKey(issuer.privateKeyDer, Buffer.from(canonicalize(unsigned)));
    expect(verifyWithDid(issuer.did, Buffer.from(canonicalize(unsigned)), sig)).toBe(true);
    expect(verifyWithDid(other.did, Buffer.from(canonicalize(unsigned)), sig)).toBe(false);
  });

  test('refuses anything that is not a credential with a supported proof', () => {
    expect(verifyCredential(null).valid).toBe(false);
    expect(verifyCredential({ type: ['VerifiableCredential'] }).reason).toBe('unsupported proof');
  });
});

describe('tags', () => {
  test('the local method ignores stop words and ranks by frequency', () => {
    expect(heuristicTags('The river and the river bank, with the bridge')).toEqual(['river', 'bank', 'bridge']);
  });

  test('with no key it uses the local method and says so', async () => {
    const out = await suggestTags('Rust rust compilers', { apiKey: '' });
    expect(out).toEqual({ tags: ['rust', 'compilers'], source: 'heuristic' });
  });

  test('a model reply is cleaned and a failed call falls back', async () => {
    const ok = jest.fn(async () => new Response(JSON.stringify({
      content: [{ type: 'text', text: '["Cooking", "bad tag!", "pasta", "pasta"]' }]
    }), { status: 200 }));
    const out = await suggestTags('text', { apiKey: 'k', fetchImpl: ok });
    expect(out).toEqual({ tags: ['cooking', 'pasta'], source: 'model' });
    const bad = jest.spyOn(console, 'error').mockImplementation(() => {});
    const fail = await suggestTags('Gardens gardens', { apiKey: 'k', fetchImpl: async () => new Response('{}', { status: 500 }) });
    bad.mockRestore();
    expect(fail.source).toBe('heuristic');
  });
});

describe('paid periods and prices', () => {
  test('PayPal custom ids are parsed strictly', () => {
    expect(parseCustomId('7|basic|30')).toEqual({ userId: 7, plan: 'basic', periodDays: 30 });
    expect(parseCustomId('7|enterprise|30')).toBeNull();
    expect(parseCustomId('7|basic|99')).toBeNull();
    expect(parseCustomId('x|basic|30')).toBeNull();
    expect(parseCustom({ userId: 1, plan: 'pro', periodDays: 365 })).toEqual({ userId: 1, plan: 'pro', periodDays: 365 });
  });

  test('annual is ten months of the monthly price, and free or enterprise cannot be bought', () => {
    expect(usdPriceFor('basic', 'monthly')).toBe('9.99');
    expect(usdPriceFor('basic', 'annual')).toBe('99.90');
    expect(usdPriceFor('pro', 'annual')).toBe('199.90');
    expect(usdPriceFor('free', 'monthly')).toBeNull();
    expect(usdPriceFor('enterprise', 'monthly')).toBeNull();
  });

  test('Paddle signatures are checked against the raw body and a five-minute window', () => {
    const body = Buffer.from('{"a":1}');
    const now = Date.now();
    const ts = String(Math.floor(now / 1000));
    const h1 = crypto.createHmac('sha256', 's').update(`${ts}:`).update(body).digest('hex');
    expect(verifyWebhookSignature('s', body, `ts=${ts};h1=${h1}`, now)).toBe(true);
    expect(verifyWebhookSignature('s', Buffer.from('{"a":2}'), `ts=${ts};h1=${h1}`, now)).toBe(false);
    expect(verifyWebhookSignature('s', body, `ts=${ts};h1=${h1}`, now + 10 * 60 * 1000)).toBe(false);
    expect(verifyWebhookSignature('s', body, `ts=${ts}`, now)).toBe(false);
  });
});
