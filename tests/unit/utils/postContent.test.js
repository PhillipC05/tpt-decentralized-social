const { sealPostContent, openPostRow } = require('../../../utils/postContent');

const KEY = '1'.repeat(64);

describe('post content at rest', () => {
  let originalKey;
  beforeAll(() => {
    originalKey = process.env.ENCRYPTION_KEY;
    process.env.ENCRYPTION_KEY = KEY;
  });
  afterAll(() => {
    process.env.ENCRYPTION_KEY = originalKey;
  });

  test('sealed content is not the plaintext and opens back to it', () => {
    const sealed = sealPostContent('hello there');
    expect(sealed).not.toContain('hello there');
    const opened = openPostRow({ id: 1, content: sealed, content_encrypted: true });
    expect(opened).toEqual({ id: 1, content: 'hello there' });
  });

  test('rows without the flag pass through, even if the text looks encrypted', () => {
    const row = { id: 2, content: 'v1:0:0:0', content_encrypted: false };
    expect(openPostRow(row)).toEqual({ id: 2, content: 'v1:0:0:0' });
    const legacy = { id: 3, content: 'plain' };
    expect(openPostRow(legacy)).toBe(legacy);
  });

  test('the storage flag is removed from opened rows', () => {
    const opened = openPostRow({ id: 4, content: sealPostContent('x'), content_encrypted: true });
    expect(Object.keys(opened)).not.toContain('content_encrypted');
  });

  test('a tampered ciphertext is refused', () => {
    const sealed = sealPostContent('abc');
    const tampered = sealed.slice(0, -1) + (sealed.endsWith('0') ? '1' : '0');
    expect(() => openPostRow({ content: tampered, content_encrypted: true })).toThrow();
  });
});
