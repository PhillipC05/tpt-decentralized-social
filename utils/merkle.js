/**
 * Merkle tree over SHA-256 content hashes, used for daily anchors.
 *
 * Leaves are domain-separated (0x00 prefix) and inner nodes use 0x01, so a leaf can never be
 * read as an inner node. An unpaired node at the end of a level is promoted unchanged, not
 * duplicated, which avoids the duplicate-leaf ambiguity. Leaves are sorted, so the root does
 * not depend on insertion order.
 */

const crypto = require('crypto');

const HEX_64 = /^[0-9a-f]{64}$/;

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest();
}

function leafNode(contentHashHex) {
  return sha256(Buffer.concat([Buffer.from([0x00]), Buffer.from(contentHashHex, 'hex')]));
}

function innerNode(left, right) {
  return sha256(Buffer.concat([Buffer.from([0x01]), left, right]));
}

function normalise(hashes) {
  for (const h of hashes) {
    if (typeof h !== 'string' || !HEX_64.test(h)) {
      throw new TypeError('Merkle leaves must be lowercase SHA-256 hex strings');
    }
  }
  return [...new Set(hashes)].sort();
}

/** @returns {string|null} root (hex), or null for an empty set */
function merkleRoot(hashes) {
  const leaves = normalise(hashes);
  if (leaves.length === 0) return null;
  let level = leaves.map(leafNode);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? innerNode(level[i], level[i + 1]) : level[i]);
    }
    level = next;
  }
  return level[0].toString('hex');
}

/**
 * Inclusion proof for one leaf.
 * @returns {{leaf: string, root: string, steps: Array<{hash: string, side: 'left'|'right'}>}|null}
 */
function merkleProof(hashes, target) {
  const leaves = normalise(hashes);
  const index = leaves.indexOf(target);
  if (index < 0) return null;
  const steps = [];
  let level = leaves.map(leafNode);
  let pos = index;
  while (level.length > 1) {
    const isRight = pos % 2 === 1;
    const sibling = isRight ? pos - 1 : pos + 1;
    if (sibling < level.length) {
      steps.push({ hash: level[sibling].toString('hex'), side: isRight ? 'left' : 'right' });
    }
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? innerNode(level[i], level[i + 1]) : level[i]);
    }
    level = next;
    pos = Math.floor(pos / 2);
  }
  return { leaf: target, root: level[0].toString('hex'), steps };
}

/** Recomputes the root from a leaf and its proof. */
function verifyProof({ leaf, root, steps }) {
  if (typeof leaf !== 'string' || !HEX_64.test(leaf)) return false;
  let node = leafNode(leaf);
  for (const step of steps || []) {
    if (typeof step.hash !== 'string' || !/^[0-9a-f]{64}$/.test(step.hash)) return false;
    const sibling = Buffer.from(step.hash, 'hex');
    if (step.side === 'left') node = innerNode(sibling, node);
    else if (step.side === 'right') node = innerNode(node, sibling);
    else return false;
  }
  return node.toString('hex') === root;
}

module.exports = { merkleRoot, merkleProof, verifyProof };
