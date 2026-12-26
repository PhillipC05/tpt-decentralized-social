/**
 * End-to-end encryption for messages, run in the browser (also loadable under Node for tests).
 *
 * Keys: each user generates an ECDH P-256 key pair here. The private key stays in this browser
 * (localStorage, under a key the caller chooses); the public key is registered with the server.
 * Messages: an AES-256-GCM key is derived from our private key and the recipient's public key
 * (ECDH), and the message is encrypted with a fresh 96-bit IV. The server only sees ciphertext.
 *
 * Note: localStorage is readable by any script running on this origin, so keep the page free of
 * third-party scripts. Export the private key (exportPrivateJwk) to keep a backup.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.TPTE2E = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  const CURVE = { name: 'ECDH', namedCurve: 'P-256' };

  function defaultSubtle() {
    if (typeof crypto !== 'undefined' && crypto.subtle) return crypto.subtle;
    throw new Error('WebCrypto is not available in this environment');
  }

  function toBase64(bytes) {
    if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
    let s = '';
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s);
  }

  function fromBase64(text) {
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(text, 'base64'));
    const s = atob(text);
    return Uint8Array.from(s, (c) => c.charCodeAt(0));
  }

  /** New key pair. Extractable so the user can back up the private key. */
  async function generateKeyPair(subtle = defaultSubtle()) {
    const pair = await subtle.generateKey(CURVE, true, ['deriveKey']);
    return {
      publicJwk: await subtle.exportKey('jwk', pair.publicKey),
      privateKey: pair.privateKey,
      privateJwk: await subtle.exportKey('jwk', pair.privateKey)
    };
  }

  /** The public part only, in the form the server accepts: kty, crv, x, y. */
  function publicOnly(jwk) {
    return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
  }

  async function importPrivate(privateJwk, subtle = defaultSubtle()) {
    return subtle.importKey('jwk', privateJwk, CURVE, true, ['deriveKey']);
  }

  async function deriveAesKey(subtle, myPrivateKey, peerPublicJwk) {
    const peer = await subtle.importKey('jwk', publicOnly(peerPublicJwk), CURVE, true, []);
    return subtle.deriveKey(
      { name: 'ECDH', public: peer }, myPrivateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }

  /**
   * @returns {Promise<{ciphertext: string, iv: string}>} base64 values for the server
   */
  async function encryptMessage(text, myPrivateKey, peerPublicJwk, subtle = defaultSubtle()) {
    const key = await deriveAesKey(subtle, myPrivateKey, peerPublicJwk);
    const iv = new Uint8Array(12);
    (typeof crypto !== 'undefined' ? crypto : require('crypto').webcrypto).getRandomValues(iv);
    const data = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
    return { ciphertext: toBase64(new Uint8Array(data)), iv: toBase64(iv) };
  }

  /**
   * Decrypts an envelope from the server. `peerPublicJwk` is the sender's key when reading an
   * inbox message, or the recipient's key when reading your own sent message.
   * @throws if the envelope was altered or the key is wrong
   */
  async function decryptMessage(envelope, myPrivateKey, peerPublicJwk, subtle = defaultSubtle()) {
    const key = await deriveAesKey(subtle, myPrivateKey, peerPublicJwk);
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: fromBase64(envelope.iv) }, key, fromBase64(envelope.ciphertext)
    );
    return new TextDecoder().decode(plain);
  }

  /** Saves the key pair in this browser. Returns nothing; use loadKeyPair to read it back. */
  function saveKeyPair(storage, storageKey, { privateJwk, publicJwk }) {
    storage.setItem(storageKey, JSON.stringify({ privateJwk, publicJwk }));
  }

  /** @returns {Promise<{privateKey: CryptoKey, privateJwk: object, publicJwk: object}|null>} */
  async function loadKeyPair(storage, storageKey, subtle = defaultSubtle()) {
    const raw = storage.getItem(storageKey);
    if (!raw) return null;
    const { privateJwk, publicJwk } = JSON.parse(raw);
    return { privateKey: await importPrivate(privateJwk, subtle), privateJwk, publicJwk };
  }

  return {
    generateKeyPair,
    publicOnly,
    importPrivate,
    encryptMessage,
    decryptMessage,
    saveKeyPair,
    loadKeyPair
  };
});
