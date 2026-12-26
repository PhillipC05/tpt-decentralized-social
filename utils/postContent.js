/**
 * Encryption at rest for post text.
 *
 * Posts written after this change store `content` encrypted with secretBox (AES-256-GCM,
 * key from ENCRYPTION_KEY) and set `content_encrypted = TRUE`. The flag, not the text,
 * says whether a value is encrypted, so a post whose text happens to look like the
 * encrypted format is never misread.
 *
 * `content_hash` and the IPFS CID are always computed from the plaintext, so the public
 * verification in the portable export is unchanged.
 */

const { encrypt, decrypt } = require('./secretBox');

/** @returns {string} the value to store in posts.content */
function sealPostContent(plaintext) {
  return encrypt(plaintext);
}

/**
 * Returns a copy of a post row with `content` in plaintext and the storage flag removed.
 * Rows without the flag (written before encryption, or inserted directly) pass through.
 */
function openPostRow(row) {
  if (!row || !Object.prototype.hasOwnProperty.call(row, 'content_encrypted')) return row;
  const { content_encrypted: encrypted, ...rest } = row;
  if (!encrypted || typeof rest.content !== 'string') return rest;
  return { ...rest, content: decrypt(rest.content) };
}

module.exports = { sealPostContent, openPostRow };
