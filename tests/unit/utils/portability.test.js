/**
 * Portable export format: verifier edge cases (no database needed)
 */

const { rawCid } = require('../../../utils/ipfs');
const {
  FORMAT, VERSION, contentHashOf, buildPortableExport, verifyPortableExport
} = require('../../../utils/portability');

function exportWith(posts) {
  return buildPortableExport({
    exportedAt: '2026-01-01T00:00:00.000Z',
    account: { username: 'u', email: 'u@example.com', emailVerified: true, createdAt: '2025-01-01T00:00:00.000Z' },
    identity: null,
    posts
  });
}

const POST = {
  content: 'hello',
  cid: rawCid('hello'),
  is_public: true,
  tags: [],
  created_at: new Date('2026-01-02T03:04:05Z')
};

describe('portable export format', () => {
  test('builds a document that verifies', () => {
    const doc = exportWith([POST]);
    expect(doc.format).toBe(FORMAT);
    expect(doc.version).toBe(VERSION);
    expect(verifyPortableExport(doc)).toEqual({ ok: true, problems: [] });
  });

  test('an unpinned post has a null cid and still verifies', () => {
    const doc = exportWith([{ ...POST, cid: null }]);
    expect(doc.posts[0].cid).toBeNull();
    expect(verifyPortableExport(doc).ok).toBe(true);
  });

  test('a wrong CID is reported', () => {
    const doc = exportWith([POST]);
    doc.posts[0].cid = rawCid('something else');
    const result = verifyPortableExport(doc);
    expect(result.ok).toBe(false);
    expect(result.problems).toEqual(['post 0: cid does not match its content']);
  });

  test('a wrong format name or version is reported', () => {
    const doc = exportWith([POST]);
    doc.format = 'other';
    doc.version = 2;
    const result = verifyPortableExport(doc);
    expect(result.ok).toBe(false);
    expect(result.problems).toEqual([`format is not ${FORMAT}`, `version is not ${VERSION}`]);
  });

  test('a document without a posts array is rejected', () => {
    const doc = exportWith([]);
    delete doc.posts;
    expect(verifyPortableExport(doc)).toEqual({ ok: false, problems: ['posts is not an array'] });
  });

  test('a non-string content is reported without throwing', () => {
    const doc = exportWith([POST]);
    doc.posts[0].content = 42;
    expect(verifyPortableExport(doc).problems).toEqual(['post 0: content is not a string']);
  });

  test('contentHashOf matches the SHA-256 of the UTF-8 bytes', () => {
    expect(contentHashOf('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});
