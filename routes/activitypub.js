/**
 * ActivityPub, read-only: WebFinger lookup, an actor per user, and an outbox of that user's
 * public posts. There is no inbox and nothing is pushed to other servers, so remote servers can
 * read public posts and verify the actor's RSA key, but cannot follow or deliver to these accounts.
 * Private posts are never included.
 */

const express = require('express');
const { db } = require('../config/database');
const { openPostRow } = require('../utils/postContent');

const router = express.Router();
const PAGE_SIZE = 20;
const AP_TYPE = 'application/activity+json';
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';

function baseUrl(req) {
  return (process.env.APP_BASE_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

async function findUser(username) {
  const row = (await db.query(
    'SELECT id, username, public_key, profile FROM users WHERE username = $1', [username]
  )).rows[0];
  return row || null;
}

function actorFor(base, user) {
  const profile = user.profile || {};
  const actor = {
    '@context': [
      'https://www.w3.org/ns/activitystreams',
      'https://w3id.org/security/v1'
    ],
    id: `${base}/users/${user.username}`,
    type: 'Person',
    preferredUsername: user.username,
    name: profile.displayName || user.username,
    outbox: `${base}/users/${user.username}/outbox`
  };
  if (profile.bio) actor.summary = profile.bio;
  if (profile.website) actor.url = profile.website;
  if (user.public_key) {
    actor.publicKey = {
      id: `${actor.id}#main-key`,
      owner: actor.id,
      publicKeyPem: user.public_key
    };
  }
  return actor;
}

router.get('/.well-known/webfinger', async (req, res) => {
  const resource = req.query.resource;
  const match = typeof resource === 'string' && /^acct:([^@\s]+)@(.+)$/.exec(resource);
  if (!match) return res.status(400).json({ error: 'resource must be acct:username@host' });
  const base = baseUrl(req);
  const host = new URL(base).host;
  if (match[2] !== host) return res.status(404).json({ error: 'Unknown account' });
  try {
    const user = await findUser(match[1]);
    if (!user) return res.status(404).json({ error: 'Unknown account' });
    res.setHeader('Content-Type', 'application/jrd+json');
    return res.status(200).json({
      subject: `acct:${user.username}@${host}`,
      links: [{ rel: 'self', type: AP_TYPE, href: `${base}/users/${user.username}` }]
    });
  } catch (err) {
    console.error('WebFinger failed:', err);
    return res.status(500).json({ error: 'WebFinger failed' });
  }
});

router.get('/users/:username', async (req, res) => {
  try {
    const user = await findUser(req.params.username);
    if (!user) return res.status(404).json({ error: 'Unknown account' });
    res.setHeader('Content-Type', AP_TYPE);
    return res.status(200).json(actorFor(baseUrl(req), user));
  } catch (err) {
    console.error('Actor lookup failed:', err);
    return res.status(500).json({ error: 'Actor lookup failed' });
  }
});

router.get('/users/:username/outbox', async (req, res) => {
  try {
    const user = await findUser(req.params.username);
    if (!user) return res.status(404).json({ error: 'Unknown account' });
    const base = baseUrl(req);
    const actor = `${base}/users/${user.username}`;
    const outbox = `${actor}/outbox`;
    res.setHeader('Content-Type', AP_TYPE);

    const total = (await db.query(
      'SELECT COUNT(*)::int AS n FROM posts WHERE user_id = $1 AND is_public = TRUE', [user.id]
    )).rows[0].n;

    if (req.query.page === undefined) {
      return res.status(200).json({
        '@context': 'https://www.w3.org/ns/activitystreams',
        id: outbox,
        type: 'OrderedCollection',
        totalItems: total,
        first: `${outbox}?page=1`
      });
    }

    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const rows = (await db.query(
      `SELECT id, content, content_encrypted, created_at FROM posts
       WHERE user_id = $1 AND is_public = TRUE
       ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`,
      [user.id, PAGE_SIZE, (page - 1) * PAGE_SIZE]
    )).rows;

    const items = rows.map((row) => {
      const { content } = openPostRow(row);
      const id = `${base}/posts/${row.id}`;
      return {
        id: `${id}/activity`,
        type: 'Create',
        actor,
        published: new Date(row.created_at).toISOString(),
        to: [PUBLIC],
        object: {
          id,
          type: 'Note',
          attributedTo: actor,
          published: new Date(row.created_at).toISOString(),
          to: [PUBLIC],
          content: `<p>${escapeHtml(content).replace(/\n/g, '<br>')}</p>`
        }
      };
    });

    const body = {
      '@context': 'https://www.w3.org/ns/activitystreams',
      id: `${outbox}?page=${page}`,
      type: 'OrderedCollectionPage',
      partOf: outbox,
      orderedItems: items
    };
    if (page * PAGE_SIZE < total) body.next = `${outbox}?page=${page + 1}`;
    return res.status(200).json(body);
  } catch (err) {
    console.error('Outbox failed:', err);
    return res.status(500).json({ error: 'Outbox failed' });
  }
});

module.exports = router;
