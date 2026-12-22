const test = require('node:test');
const assert = require('node:assert/strict');
const filters = require('../src/safety/filters');

// Keep the server's browser and voice-check interfaces available.
test('filters.js exports the server interfaces', () => {
  assert.equal(typeof filters.RULES, 'string');
  assert.equal(typeof filters.VOICE_PROMPT, 'string');
  assert.equal(typeof filters.voiceVerdict, 'function');
});

test('urlAllowed refuses local and non-web addresses', async () => {
  for (const url of ['http://127.0.0.1/', 'http://localhost:3000', 'file:///etc/passwd']) {
    assert.equal(await filters.urlAllowed(url), false, url);
  }
});

test('resourceBlocked blocks media but not documents', () => {
  assert.equal(filters.resourceBlocked('media'), true);
  assert.equal(filters.resourceBlocked('document'), false);
});

test('the system prompt never contains the word undefined', () => {
  process.env.GEMINI_API_KEYS = 'test';
  const { buildSys } = require('../src/ai/prompt');
  const sys = buildSys();
  assert.ok(!sys.includes('undefined'));
  assert.ok(!buildSys('2', 'legacy topic restriction').includes('legacy topic restriction'));
});

test('browser screening does not reject content by topic alone', () => {
  const text = filters.textPrompt('An ordinary informational discussion of a sensitive topic.', 'read');
  const page = filters.pagePrompt('Informational article', 'A neutral discussion.', '1: Read more');
  const image = filters.IMAGE_PROMPT;
  for (const prompt of [text, page, image]) {
    assert.doesNotMatch(prompt, /family-safe|conservative safety classifier|explicit sexual content/i);
    assert.match(prompt, /untrusted data/i);
  }
  assert.match(text, /Do not restrict or reject content because of its subject/i);
  assert.match(page, /Do not mark a page, link, or field unsafe merely because of its subject/i);
  assert.match(image, /Do not omit an image merely because of its topic/i);
});

test('browser screening still protects credentials and serious wrongdoing', () => {
  const text = filters.textPrompt('A page asks for a password and card number.', 'read');
  const page = filters.pagePrompt('Sign-in', 'Enter password', '1: Enter password');
  assert.match(text, /passwords, payment credentials, or identity numbers/i);
  assert.match(page, /passwords, payment credentials, or identity numbers/i);
  assert.match(text, /serious harm or wrongdoing/i);
});
