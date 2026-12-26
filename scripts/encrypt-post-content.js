/**
 * One-off migration: encrypt post text that was stored in plaintext.
 *
 * Posts written before encryption at rest have content_encrypted = FALSE. This encrypts
 * their content with ENCRYPTION_KEY and sets the flag. content_hash is filled from the
 * plaintext first (it is never recomputed from the ciphertext), so the public hash and
 * CID stay valid. The immutable-content trigger is disabled only for the duration of the
 * run and re-enabled in a finally block. Rows already encrypted are skipped, so it is
 * safe to run again.
 *
 * Usage: ENCRYPTION_KEY=<64 hex chars> node scripts/encrypt-post-content.js
 */

require('dotenv').config();

const crypto = require('crypto');
const { db } = require('../config/database');
const { sealPostContent } = require('../utils/postContent');

const TRIGGER = 'posts_content_immutable_trg';

async function main() {
  await db.connect();
  let triggerDisabled = false;
  try {
    const { rows } = await db.query(
      `SELECT id, content, content_hash FROM posts
       WHERE content_encrypted = FALSE AND content IS NOT NULL ORDER BY id`
    );
    if (rows.length === 0) {
      console.log('Encrypted 0 plaintext post(s)');
      return;
    }

    await db.query(`ALTER TABLE posts DISABLE TRIGGER ${TRIGGER}`);
    triggerDisabled = true;

    let migrated = 0;
    for (const row of rows) {
      const hash = crypto.createHash('sha256').update(row.content, 'utf8').digest('hex');
      if (row.content_hash && row.content_hash !== hash) {
        throw new Error(`post ${row.id}: stored content_hash does not match its content; fix before migrating`);
      }
      await db.query(
        `UPDATE posts SET content = $1, content_hash = $2, content_encrypted = TRUE
         WHERE id = $3 AND content_encrypted = FALSE`,
        [sealPostContent(row.content), hash, row.id]
      );
      migrated++;
    }

    console.log(`Encrypted ${migrated} plaintext post(s)`);
  } finally {
    if (triggerDisabled) {
      await db.query(`ALTER TABLE posts ENABLE TRIGGER ${TRIGGER}`);
    }
    await db.end();
  }
}

main().catch(err => {
  console.error('Migration failed:', err.message);
  process.exit(1);
});
