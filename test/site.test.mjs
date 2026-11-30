// the site checks against a made-up site served on this computer; no outside request is made
import test from 'node:test'; import assert from 'node:assert/strict'; import Module from 'module'; import http from 'http';
const real = Module.createRequire(import.meta.url);
const load = Module._load;
Module._load = function (id, ...rest) { return id === 'obsidian' ? { Plugin: class {}, ItemView: class {}, Modal: class {}, Notice: class {}, requestUrl: async () => ({ status: 500, text: '' }) } : load.call(this, id, ...rest); };
const { core } = real('../main.js');

const key = 'AKIA' + 'TESTKEY123456789'.slice(0, 16);
const pages = {
  '/': [200, 'text/html', '<html><head><title>Test shop</title></head><script src="/app.js"></script><script src="https://elsewhere.net/x.js"></script><link href="/wp-content/a.css"></html>'],
  '/app.js': [200, 'application/javascript', 'const k="' + key + '";'],
  '/.env': [200, 'text/plain', 'DB_PASSWORD=very-secret-value\n'],
  '/.git/HEAD': [200, 'text/plain', 'ref: refs/heads/main\n'],
  // a "not found" page that answers 200 must not count as a finding
  '/backup.sql': [200, 'text/html', '<h1>Page not found</h1>'],
  '/robots.txt': [200, 'text/plain', 'User-agent: *\nDisallow: /admin\n'],
  '/.well-known/security.txt': [200, 'text/plain', 'Contact: mailto:sec@example.test\n'],
};
const asked = [];
const server = http.createServer((q, s) => {
  asked.push(q.headers['x-host'] + q.url);
  const p = pages[q.url] || [404, 'text/plain', 'no'];
  const h = { 'content-type': p[1], server: 'nginx/1.0' };
  if (q.headers.origin) { h['access-control-allow-origin'] = q.headers.origin; h['access-control-allow-credentials'] = 'true'; }
  s.writeHead(p[0], h); s.end(p[2]);
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const toTest = { request: (u, o, cb) => http.request({ host: '127.0.0.1', port: server.address().port, path: u.pathname + u.search, method: o.method, headers: { ...o.headers, 'x-host': u.hostname } }, cb) };
globalThis.window = { require: (n) => (n === 'https' || n === 'http' ? toTest : real(n)) };
test.after(() => server.close());

const run = (id, ctx = {}) => [...core.CHECKS.visit, ...core.CHECKS.audit].find((c) => c.id === id).run('shop.test', ctx);

test('exposed files: only the real ones, and none of their contents', async () => {
  const rows = await run('paths');
  assert.deepEqual(rows.map((r) => r[0]).sort(), ['/.env', '/.git/HEAD']);
  assert.ok(!JSON.stringify(rows).includes('very-secret-value'));
});

test('keys: found in the own script, masked, other hosts not asked', async () => {
  asked.length = 0;
  const rows = await run('keys');
  assert.equal(rows.length, 1); assert.equal(rows[0][3], 'bad');
  assert.ok(!JSON.stringify(rows).includes(key));
  assert.ok(!asked.some((a) => a.startsWith('elsewhere.net')), asked.join());
});

test('CORS that trusts any origin with cookies is a problem', async () => {
  assert.equal((await run('cors'))[0][3], 'bad');
});

test('front page: title, technology, headers', async () => {
  const ctx = {};
  const answer = await run('answer', ctx), guard = await run('protect', ctx);
  assert.ok(answer.some((r) => r[0] === 'Заголовок' && r[1] === 'Test shop'));
  assert.ok(answer.some((r) => r[1] === 'WordPress'));
  assert.equal(guard[0][0], 'Итог');
});

test('robots.txt and security.txt', async () => {
  const rows = await run('files', {});
  assert.ok(rows.some((r) => r[0] === 'security.txt' && r[3] === 'ok'));
  assert.ok(rows.some((r) => r[0] === 'Закрыт от поиска' && r[1] === '/admin'));
});
