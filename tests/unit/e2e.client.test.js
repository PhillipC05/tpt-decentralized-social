/**
 * The browser module, run under Node. Checks the round trip between two users, that the server
 * never needs a private key, and that tampering and wrong keys are refused.
 */

const { webcrypto } = require('crypto');
const e2e = require('../../static/js/e2e');

const subtle = webcrypto.subtle;

function memoryStorage() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)) };
}

describe('end-to-end message module', () => {
  let alice;
  let bob;

  beforeAll(async () => {
    alice = await e2e.generateKeyPair(subtle);
    bob = await e2e.generateKeyPair(subtle);
  });

  test('a message encrypted to Bob opens for Bob and only Bob', async () => {
    const env = await e2e.encryptMessage('meet at noon', alice.privateKey, bob.publicJwk, subtle);
    expect(env.ciphertext).not.toContain('noon');
    expect(Buffer.from(env.iv, 'base64')).toHaveLength(12);

    const bobPriv = await e2e.importPrivate(bob.privateJwk, subtle);
    const text = await e2e.decryptMessage(env, bobPriv, alice.publicJwk, subtle);
    expect(text).toBe('meet at noon');

    const eve = await e2e.generateKeyPair(subtle);
    await expect(e2e.decryptMessage(env, eve.privateKey, alice.publicJwk, subtle)).rejects.toThrow();
  });

  test('a changed ciphertext is refused', async () => {
    const env = await e2e.encryptMessage('hello', alice.privateKey, bob.publicJwk, subtle);
    const bytes = Buffer.from(env.ciphertext, 'base64');
    bytes[0] ^= 0x01;
    const bobPriv = await e2e.importPrivate(bob.privateJwk, subtle);
    await expect(
      e2e.decryptMessage({ ...env, ciphertext: bytes.toString('base64') }, bobPriv, alice.publicJwk, subtle)
    ).rejects.toThrow();
  });

  test('each message uses a fresh IV', async () => {
    const a = await e2e.encryptMessage('same', alice.privateKey, bob.publicJwk, subtle);
    const b = await e2e.encryptMessage('same', alice.privateKey, bob.publicJwk, subtle);
    expect(a.iv).not.toBe(b.iv);
    expect(a.ciphertext).not.toBe(b.ciphertext);
  });

  test('the public key carries no private part', () => {
    const pub = e2e.publicOnly(alice.privateJwk);
    expect(pub).toEqual({ kty: 'EC', crv: 'P-256', x: alice.publicJwk.x, y: alice.publicJwk.y });
    expect(pub.d).toBeUndefined();
  });

  test('a saved key pair loads back with a usable private key', async () => {
    const storage = memoryStorage();
    e2e.saveKeyPair(storage, 'k', alice);
    const loaded = await e2e.loadKeyPair(storage, 'k', subtle);
    const env = await e2e.encryptMessage('round trip', loaded.privateKey, bob.publicJwk, subtle);
    const bobPriv = await e2e.importPrivate(bob.privateJwk, subtle);
    expect(await e2e.decryptMessage(env, bobPriv, alice.publicJwk, subtle)).toBe('round trip');
    expect(await e2e.loadKeyPair(memoryStorage(), 'missing', subtle)).toBeNull();
  });
});
