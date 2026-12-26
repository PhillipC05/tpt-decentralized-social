/**
 * Portable account export: a versioned JSON format that a recipient can check without
 * trusting this service. Each post carries its SHA-256 content hash and, when the post was
 * pinned, its IPFS CID. Both are recomputed from the content by verifyPortableExport().
 *
 * Secrets never appear in this export: no password hash, private keys, MFA secret,
 * recovery codes or sessions. The export is not signed; integrity is per post.
 */

const crypto = require('crypto');
const { rawCid } = require('./ipfs');

const FORMAT = 'tpt-portable-account';
const VERSION = 1;

/** SHA-256 of the post content (UTF-8 bytes), hex-encoded. */
function contentHashOf(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

/**
 * Builds the export document.
 * @param {object} args
 * @param {string} args.exportedAt ISO timestamp
 * @param {{username: string, email: string, emailVerified: boolean, createdAt: Date}} args.account
 * @param {{did: string, didDocument: object}|null} args.identity null when the account has no DID yet
 * @param {Array<{content: string, cid: string|null, is_public: boolean, tags: any, created_at: Date}>} args.posts
 */
function buildPortableExport({ exportedAt, account, identity, posts }) {
  return {
    format: FORMAT,
    version: VERSION,
    exportedAt,
    verification: {
      contentHash: 'SHA-256 of the post content (UTF-8 bytes), lowercase hex',
      cid: 'IPFS CIDv1 of the content bytes: raw codec, sha2-256, base32 with multibase prefix "b". Null when the post was not pinned'
    },
    account,
    identity,
    posts: posts.map((post) => ({
      content: post.content,
      contentHash: contentHashOf(post.content),
      cid: post.cid || null,
      isPublic: Boolean(post.is_public),
      tags: post.tags || [],
      createdAt: new Date(post.created_at).toISOString()
    }))
  };
}

/**
 * Recomputes each post's hash and CID from its content.
 * @returns {{ok: boolean, problems: string[]}}
 */
function verifyPortableExport(doc) {
  const problems = [];
  if (!doc || doc.format !== FORMAT) problems.push(`format is not ${FORMAT}`);
  if (!doc || doc.version !== VERSION) problems.push(`version is not ${VERSION}`);
  if (!doc || !Array.isArray(doc.posts)) {
    problems.push('posts is not an array');
    return { ok: false, problems };
  }

  doc.posts.forEach((post, i) => {
    if (typeof post.content !== 'string') {
      problems.push(`post ${i}: content is not a string`);
      return;
    }
    if (post.contentHash !== contentHashOf(post.content)) {
      problems.push(`post ${i}: contentHash does not match its content`);
    }
    if (post.cid !== null && post.cid !== undefined && rawCid(post.content) !== post.cid) {
      problems.push(`post ${i}: cid does not match its content`);
    }
  });

  return { ok: problems.length === 0, problems };
}

module.exports = { FORMAT, VERSION, contentHashOf, buildPortableExport, verifyPortableExport };
