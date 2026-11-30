// node --test : the parts that need no network and no app
import test from 'node:test'; import assert from 'node:assert/strict'; import Module from 'module';
const load = Module._load;
Module._load = function (id, ...rest) { return id === 'obsidian' ? { Plugin: class {}, ItemView: class {}, Modal: class {}, Notice: class {}, requestUrl: async () => ({ status: 500, text: '' }) } : load.call(this, id, ...rest); };
const { core } = Module.createRequire(import.meta.url)('../main.js');

test('what was typed', () => {
  const t = (s) => { const r = core.detect(s); return r.type + ' ' + r.value; };
  assert.equal(t('https://Example.com/a?b'), 'domain example.com');
  assert.equal(t('8.8.8.8'), 'ip 8.8.8.8');
  assert.equal(t('999.1.1.1'), 'text 999.1.1.1');
  assert.equal(t('2001:4860:4860::8888'), 'ip 2001:4860:4860::8888');
  assert.equal(t('@octocat'), 'user octocat');
  assert.equal(t('octocat'), 'user octocat');
  assert.equal(t('два слова'), 'text два слова');
  assert.equal(core.detect('пример.рф').type, 'domain');
  assert.equal(t('Name@Example.com'), 'email name@example.com');
  assert.equal(t('+7 (900) 000-00-00'), 'phone +79000000000');
  assert.equal(t('8 900 000 00 00'), 'phone +79000000000');
  assert.equal(core.detect('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa').type, 'crypto');
  assert.equal(core.detect('0x' + 'a'.repeat(40)).type, 'crypto');
  assert.equal(core.detect('Заметка.md').type, 'text');
});

test('local addresses stay at home', () => {
  for (const ip of ['10.1.2.3', '192.168.0.1', '172.20.0.1', '127.0.0.1', '100.64.0.1', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:192.168.1.1', '169.254.169.254']) assert.ok(core.isLocalIp(ip), ip);
  for (const ip of ['8.8.8.8', '172.32.0.1', '2001:4860::1']) assert.ok(!core.isLocalIp(ip), ip);
});

test('reverse names', () => {
  assert.equal(core.reverseName('1.2.3.4'), '4.3.2.1.in-addr.arpa');
  assert.equal(core.reverseName('2001:db8::1'), '1.' + '0.'.repeat(23) + '8.b.d.0.1.0.0.2.ip6.arpa');
});

test('subdomains: only names under the domain, once each', () => {
  assert.deepEqual(core.subdomains([{ name_value: '*.a.example.com\nexample.com\nevil-example.com' }, { name_value: 'a.example.com\nB.example.com\nx y.example.com' }], 'example.com'), ['a.example.com', 'b.example.com']);
});

test('text from outside cannot become markup in the note', () => {
  const md = core.report('x', [{ title: 'DNS', source: 's', rows: [['TXT', 'a`\n![img](https://t.example/p.png)']], error: '' }], 'now');
  const line = md.split('\n').find((l) => l.startsWith('- TXT'));
  assert.equal(line, '- TXT: `a ![img](https://t.example/p.png)`');
});

test('a site that does not answer is "unknown", never "no"', async () => {
  for (const s of core.SITES) assert.equal((await core.checkSite(s, 'someone')).state, 'unknown', s.n);
});

test('photo metadata', () => {
  assert.throws(() => core.exif(new Uint8Array(20).buffer), /JPEG/);
  // a small JPEG: one APP1 block, camera name and coordinates
  const t = new DataView(new ArrayBuffer(200)); const le = true;
  t.setUint16(0, 0x4949); t.setUint16(2, 42, le); t.setUint32(4, 8, le);
  const entry = (at, tag, type, count, value) => { t.setUint16(at, tag, le); t.setUint16(at + 2, type, le); t.setUint32(at + 4, count, le); t.setUint32(at + 8, value, le); };
  t.setUint16(8, 2, le); entry(10, 0x010f, 2, 6, 40); entry(22, 0x8825, 4, 1, 50);
  [...'Canon\0'].forEach((c, i) => t.setUint8(40 + i, c.charCodeAt(0)));
  t.setUint16(50, 4, le);
  entry(52, 1, 2, 2, 0x4e); entry(64, 2, 5, 3, 110); entry(76, 3, 2, 2, 0x45); entry(88, 4, 5, 3, 140);
  [55, 30, 0].forEach((v, i) => { t.setUint32(110 + i * 8, v, le); t.setUint32(114 + i * 8, 1, le); });
  [37, 15, 0].forEach((v, i) => { t.setUint32(140 + i * 8, v, le); t.setUint32(144 + i * 8, 1, le); });
  const jpg = new Uint8Array(12 + 200); jpg.set([0xff, 0xd8, 0xff, 0xe1, 0, 208, 0x45, 0x78, 0x69, 0x66, 0, 0]); jpg.set(new Uint8Array(t.buffer), 12);
  assert.deepEqual(core.exif(jpg.buffer).map((r) => r.slice(0, 2)), [['Камера', 'Canon'], ['Координаты', '55.500000, 37.250000']]);
  assert.match(core.exif(jpg.buffer)[1][2], /openstreetmap/);
  // cut off anywhere, it must not throw anything but its own message
  for (let n = 12; n < jpg.length; n += 7) core.exif(jpg.slice(0, n).buffer);
});

test('mail protection verdicts', () => {
  const v = (spf, dmarc) => core.mailVerdict(spf, dmarc).map((r) => r[3]);
  assert.deepEqual(v(['v=spf1 -all'], ['v=DMARC1; p=reject']), ['ok', 'ok']);
  assert.deepEqual(v(['v=spf1 ~all'], ['v=DMARC1; p=none']), ['warn', 'warn']);
  assert.deepEqual(v(['v=spf1 +all'], []), ['bad', 'bad']);
  assert.deepEqual(v(['v=spf1 -all', 'v=spf1 a -all'], ['v=DMARC1; sp=reject; p=quarantine']), ['bad', 'ok']);
});

test('protective headers and cookies', () => {
  const bare = core.protection({ server: 'nginx/1.2', 'set-cookie': ['sid=1; Path=/'] }, true);
  const of = (rows, n) => rows.find((r) => r[0] === n);
  assert.equal(of(bare, 'HSTS')[3], 'warn');
  assert.match(of(bare, 'Cookie sid')[1], /Secure, HttpOnly, SameSite/);
  assert.equal(of(bare, 'Версия сервера')[3], 'warn');
  const good = core.protection({ 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'set-cookie': ['a=1; Secure; HttpOnly; SameSite=Lax'] }, true);
  for (const n of ['HSTS', 'Content-Security-Policy', 'Защита от вставки во фрейм', 'X-Content-Type-Options', 'Cookie a']) assert.equal(of(good, n)[3], 'ok', n);
});

test('a found key is never shown whole', () => {
  const key = 'AKIA' + 'ABCDEFGH12345678';
  const [hit] = core.secretsIn('var k = "' + key + '"; var again = "' + key + '";');
  assert.equal(core.secretsIn('var k = "' + key + '"').length, 1);
  assert.ok(!hit.shown.includes(key.slice(6)));
});

test('the audit reads only scripts of the checked domain', () => {
  const html = '<script src="/a.js"></script><script src="https://cdn.example.com/b.js"></script><script src="https://other.net/c.js"></script><script src="//evilexample.com/d.js"></script><script src="data:text/javascript,1"></script>';
  assert.deepEqual(core.ownScripts(html, 'https://example.com/', 'example.com'), ['https://example.com/a.js', 'https://cdn.example.com/b.js']);
});

test('requests to a local address are refused before anything is sent', async () => {
  globalThis.window = { require: Module.createRequire(import.meta.url) };
  for (const u of ['http://127.0.0.1/', 'http://[::1]/', 'http://192.168.1.1/', 'http://169.254.169.254/latest']) await assert.rejects(core.fetchRaw(u), /локальную/, u);
  // a name that resolves to this computer is refused too
  await assert.rejects(core.fetchRaw('http://localhost:9/'), /локальную/);
  await assert.rejects(core.fetchRaw('file:///etc/passwd'), /не поддерживается/);
});

test('block lists: a refusal is not "listed" and not "clean"', () => {
  assert.equal(core.listing(['127.255.255.254']), 'refused');
  assert.equal(core.listing(['127.0.0.2']), 'listed');
  assert.equal(core.listing([]), 'clean');
});

test('what a phone number says by itself', () => {
  const m = Object.fromEntries(core.phoneRows('+79000000000').map((r) => [r[0], r[1]]));
  assert.equal(m['Страна по коду'], 'Россия'); assert.equal(m['Тип по коду'], 'мобильный');
  assert.equal(core.phoneRows('+375291112233')[1][1], 'Беларусь');
});

test('folders and names typed by hand stay inside the vault', () => {
  assert.equal(core.folderPath(['..', '..', '.basalt', 'plugins', '', 'x'].join(String.fromCharCode(92))), 'basalt/plugins/x');
  assert.equal(core.folderPath('OSINT/сайты/'), 'OSINT/сайты');
  assert.ok(!/[\/]/.test(core.fileName('../a/b')));
});

test('board cards: the subject first, one card per source tied to it', () => {
  const cards = core.boardCards('example.com', 'Домен', [{ title: 'DNS', source: 's', rows: [['A', '1.2.3.4']], error: '' }, { title: 'CORS', source: 's', rows: [['CORS', 'x', undefined, 'bad']], error: '' }], 'now', false);
  assert.equal(cards.length, 3); assert.equal(cards[0].parent, undefined);
  assert.deepEqual(cards.slice(1).map((c) => c.parent), [0, 0]); assert.equal(cards[2].color, '#e5484d');
  assert.equal(core.boardCards('x', 'k', [], 'now', true).length, 1);
});

test('every check has its own title inside a kind of search', () => {
  for (const [kind, list] of Object.entries(core.CHECKS)) {
    const all = kind === 'visit' || kind === 'audit' ? core.CHECKS.domain.concat(core.CHECKS.visit, core.CHECKS.audit) : list;
    assert.equal(new Set(all.map((c) => c.title)).size, all.length, kind);
  }
});

test('scripts follow the same rules as the tab', () => {
  const ids = (ask) => core.chosenChecks('domain', 'shop.test', ask).map((c) => c.id);
  assert.ok(!ids({}).some((i) => ['answer', 'paths', 'keys'].includes(i)));
  assert.ok(ids({ visit: true }).includes('answer') && !ids({ visit: true }).includes('paths'));
  assert.throws(() => ids({ audit: true }), /permission/);
  assert.throws(() => ids({ audit: true, permission: 'other.test' }), /permission/);
  assert.ok(ids({ audit: true, permission: 'shop.test' }).includes('paths'));
  assert.throws(() => ids({ only: ['paths'] }), /нет такого раздела/);
  assert.deepEqual(ids({ only: ['dns'] }), ['dns']);
});
