/**
 * Tag suggestions for a post.
 *
 * With ANTHROPIC_API_KEY set, the post text is sent to the Claude API (model claude-haiku-5-5) to
 * suggest up to five tags. Without a key, or if the call fails, a local word-frequency method is
 * used and nothing leaves the server. The response says which one answered.
 */

const STOPWORDS = new Set((
  'the and for are but not you all any can had her was one our out day get has him his how its ' +
  'new now see two way who did yes let put say she too use that this with have from they will ' +
  'would there their what about which when your just like more some than then them been into ' +
  'also only very much such over here where while other could should these those were being'
).split(' '));

const MAX_TAGS = 5;
const TAG_RE = /^[a-z0-9-]{2,30}$/;

function heuristicTags(text) {
  const counts = new Map();
  for (const word of String(text).toLowerCase().match(/[a-z][a-z0-9-]{2,29}/g) || []) {
    if (STOPWORDS.has(word)) continue;
    counts.set(word, (counts.get(word) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, MAX_TAGS)
    .map(([word]) => word);
}

async function modelTags(text, apiKey, fetchImpl = fetch) {
  const res = await fetchImpl('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
      'content-type': 'application/json'
    },
    body: JSON.stringify({
      model: 'claude-haiku-5-5',
      max_tokens: 120,
      messages: [{
        role: 'user',
        content: 'Suggest up to five short topic tags for the post below. Reply with only a JSON array of ' +
          'lowercase strings, using letters, digits and hyphens.\n\nPost:\n' + text
      }]
    }),
    signal: AbortSignal.timeout(15000)
  });
  if (!res.ok) throw new Error(`Claude API returned HTTP ${res.status}`);
  const json = await res.json();
  const block = (json.content || []).find((b) => b.type === 'text');
  const match = block && block.text.match(/\[[\s\S]*\]/);
  if (!match) throw new Error('No tag list in the model reply');
  const parsed = JSON.parse(match[0]);
  if (!Array.isArray(parsed)) throw new Error('Model reply is not an array');
  const tags = [...new Set(parsed.filter((t) => typeof t === 'string').map((t) => t.toLowerCase()))]
    .filter((t) => TAG_RE.test(t))
    .slice(0, MAX_TAGS);
  if (tags.length === 0) throw new Error('Model suggested no valid tags');
  return tags;
}

/** @returns {Promise<{tags: string[], source: 'model'|'heuristic'}>} */
async function suggestTags(text, { apiKey = process.env.ANTHROPIC_API_KEY, fetchImpl } = {}) {
  if (apiKey) {
    try {
      return { tags: await modelTags(text, apiKey, fetchImpl), source: 'model' };
    } catch (err) {
      console.error('Tag suggestion via Claude failed; using the local method:', err.message);
    }
  }
  return { tags: heuristicTags(text), source: 'heuristic' };
}

module.exports = { suggestTags, heuristicTags };
