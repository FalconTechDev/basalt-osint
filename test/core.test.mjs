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

test('blockchain input: wallets, operations, gifts', () => {
  const t = (s) => { const r = core.detect(s); return r.type + ' ' + r.value; };
  assert.equal(t('https://t.me/nft/PlushPepe-1'), 'gift PlushPepe-1');
  assert.equal(t('t.me/nft/EasterEgg-49790'), 'gift EasterEgg-49790');
  assert.equal(core.detect('a'.repeat(64)).type, 'tx');
  assert.equal(core.detect('0x' + 'b'.repeat(64)).type, 'tx');
  assert.equal(core.detect('UQ' + 'A'.repeat(46)).type, 'crypto');
  assert.equal(core.coinOf('0:' + 'ab'.repeat(32)), 'TON');
  assert.equal(t('Foundation.ton'), 'crypto foundation.ton');
  // 48 hex signs are neither a wallet nor an operation
  assert.equal(core.detect('ab'.repeat(24)).type, 'text');
});

test('a TON address in the form wallets show it', () => {
  // the all-zero address is the well-known check value of the format
  assert.equal(core.tonFriendly('0:' + '0'.repeat(64)), 'UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ');
});

test('big amounts keep every digit', () => {
  assert.equal(core.units('123456789012345678901234567', 18), '123456789.012345');
  assert.equal(core.units('5000000', 9), '0.005');
  assert.equal(core.units('0', 8), '0');
});

test('who the wallet dealt with: change to itself is not a counterparty', () => {
  const out = (a, v) => ({ scriptpubkey_address: a, value: v });
  const { moves, history } = core.utxoFlows('me', [
    { txid: '1', status: { block_time: 1 }, vin: [{ prevout: out('me', 1000) }], vout: [out('shop', 700), out('me', 290)] },
    { txid: '2', status: { block_time: 2 }, vin: [{ prevout: out('boss', 5000) }], vout: [out('me', 500), out('boss', 4480)] },
  ]);
  const list = core.tally(moves);
  assert.deepEqual(list.map((p) => [p.peer, p.inN, p.outN, String(p.inSum), String(p.outSum)]).sort(), [['boss', 1, 0, '500', '0'], ['shop', 0, 1, '0', '700']]);
  assert.deepEqual(history.map((h) => String(h.net)), ['-710', '500']);
});

test('Telegram gifts are told apart from other things on a wallet', () => {
  const rows = core.nftRows([
    { address: 'x', collection: { name: 'Some art' }, metadata: { name: 'Art #1' } },
    { address: 'y', collection: { name: 'Easter Eggs' }, metadata: { name: 'Easter Egg #49790', image: 'https://nft.fragment.com/gift/easteregg-49790.webp', attributes: [{ trait_type: 'Model', value: 'Bronze' }] } },
  ]);
  assert.equal(rows[0][0], 'Подарок Telegram'); assert.match(rows[0][1], /Model: Bronze/); assert.equal(rows[0][2], 'https://t.me/nft/EasterEgg-49790');
  assert.equal(rows[1][0], 'NFT');
});

test('a gift page: fields as text, no markup left', () => {
  const rows = core.giftPage('<meta property="og:title" content="Test Gift #5"><table><tr><th>Owner</th><td><a href="https://t.me/somebody"><span>A &amp; B</span></a></td></tr><tr><th>Model</th><td>Red <mark>3%</mark></td></tr></table>', 'TestGift-5');
  assert.deepEqual(rows.map((r) => r.slice(0, 3)), [['Подарок', 'Test Gift #5', 'https://t.me/nft/TestGift-5'], ['Владелец', 'A & B', 'https://t.me/somebody'], ['Модель', 'Red (3%)', undefined]]);
  assert.deepEqual(core.giftPage('<html></html>', 'x-1'), []);
});

test('names in the wallet graph cannot become markup', () => {
  const cards = core.graphCards('W', [Object.assign(['a', 'b'], { peer: { address: 'addr`<img src=x>', name: '![x](https://t.example/p.png)', scam: true, text: 't' } })], 'now');
  assert.equal(cards.length, 2); assert.equal(cards[1].color, '#e5484d');
  assert.ok(!cards[1].text.includes('![')); assert.ok(!/\*\*[^\n]*\]\(/.test(cards[1].text));
});

test('a key is sent only to the service that issued it', () => {
  Object.assign(core.KEYS, { github: 'g', tonapi: 't', urlscan: 'u' });
  assert.deepEqual(core.keyFor('https://api.github.com/users/x'), { Authorization: 'Bearer g' });
  assert.deepEqual(core.keyFor('https://tonapi.io/v2/x'), { Authorization: 'Bearer t' });
  assert.deepEqual(core.keyFor('https://urlscan.io/api'), { 'API-Key': 'u' });
  for (const u of ['http://api.github.com/x', 'https://github.com/x', 'https://api.github.com.evil.test/x', 'https://evil.test/?u=https://tonapi.io']) assert.deepEqual(core.keyFor(u), {}, u);
  for (const k of Object.keys(core.KEYS)) delete core.KEYS[k];
});

test('similar domains and connected services', () => {
  const l = core.lookalikes('shop.test');
  assert.ok(l.includes('sh0p.test') && l.includes('shpo.test') && l.includes('shop.com') && !l.includes('shop.test'));
  assert.deepEqual(core.servicesIn(['google-site-verification=abc', 'v=spf1 include:_spf.google.com -all']).map((r) => r[1]), ['Google (Search Console / Workspace)', 'почта Google']);
});

test('every wallet network has its checks', () => {
  for (const a of ['UQ' + 'A'.repeat(46), '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '0x' + 'a'.repeat(40)]) {
    const list = core.checksFor('crypto', a);
    assert.ok(list.some((c) => c.id === 'peers') && list.some((c) => c.id === 'history'), a);
    assert.equal(new Set(list.map((c) => c.id)).size, list.length);
  }
});

test('who owns a gift: only what the page itself gives', () => {
  const of = (text, link) => core.ownerOf([['Подарок', 'x'], ['Владелец', text, link]]);
  assert.deepEqual(of('Some Person'), { kind: 'shown', shown: 'Some Person' });
  assert.equal(of('somename.t.me').kind, 'tonname'); assert.equal(of('somename.t.me').user, 'somename');
  assert.equal(of('UQ' + 'A'.repeat(46)).kind, 'wallet');
  assert.deepEqual([of('Name', 'https://t.me/somebody').kind, of('Name', 'https://t.me/somebody').user], ['account', 'somebody']);
  // a link to the gift itself or to somewhere else is not an account
  assert.equal(of('Name', 'https://t.me/nft/Gift-1').kind, 'shown');
  assert.equal(core.ownerOf([['Модель', 'Red']]), null);
  assert.deepEqual(core.walletNames([{ collection: { name: 'Telegram Usernames' }, metadata: { name: '@coolname' } }, { collection: { name: 'Art' }, metadata: { name: '@notaname' } }, { collection: { name: 'Telegram Usernames' }, metadata: { name: 'bad name!' } }]), ['coolname']);
  assert.equal(core.telegramPage('<meta property="og:title" content="Telegram: Contact @x">'), null);
});

test('a plain row carries no jump target of its own', () => {
  // rows are lists, and lists have methods such as "find": a target must never be read from such a name
  const [r] = core.phoneRows('+79000000000');
  assert.equal(r.seek, undefined);
});

test('pictures load only from the services the data comes from', () => {
  for (const u of ['https://nft.fragment.com/gift/x-1.webp', 'https://cache.tonapi.io/imgproxy/a', 'https://cdn4.telesco.pe/file/a.jpg', 'https://avatars.githubusercontent.com/u/1']) assert.ok(core.safeImage(u), u);
  for (const u of ['http://nft.fragment.com/a', 'https://evil.test/a.png', 'https://nft.fragment.com.evil.test/a', 'https://eviltelesco.pe/a', 'https://user@nft.fragment.com/a', 'https://nft.fragment.com:8443/a', 'data:image/png;base64,AA', 'javascript:alert(1)', '', null]) assert.equal(core.safeImage(u), '', String(u));
});

test('what in a board card can be looked up', () => {
  const text = '## Заметка и т.д.\n`8.8.8.8`, сайт https://github.com/a/b и почта name@example.com.\nтел +7 900 000-00-00, @octocat, файл Отчёт.md, локальный 192.168.0.1\nt.me/nft/PlushPepe-1 и просто слово';
  assert.deepEqual(core.targetsIn(text).map((t) => t.value).sort(), ['+79000000000', '8.8.8.8', '@octocat', 'github.com', 'name@example.com', 't.me/nft/PlushPepe-1'].sort());
  assert.deepEqual(core.targetsIn('обычный текст без адресов, напр. вот'), []);
});

// a made-up ledger: root sends to alice and to an exchange; alice sends on - one transfer before the money arrived
const A = { id: 'COIN', symbol: 'COIN', decimals: 0 };
const mv = (peer, amount, time, inn = false, name = '', asset = A) => ({ peer, amount: amount === null ? null : BigInt(amount), time, in: inn, name, scam: false, asset, url: 'https://x.test/' + time });
const books = {
  root: [mv('alice', 900, 100), mv('hot', 500, 110, false, 'Bybit'), mv('dust', 1, 120), mv('other', 700, 90, false, '', { id: 'FAKE', symbol: 'COIN', decimals: 0 }), mv('alice', 50, 130)],
  alice: [mv('bob', 400, 50), mv('carol', 800, 200), mv('root', 100, 210)],
  carol: [mv('dan', 10, 150), mv('erin', 790, 300)],
  erin: [],
  hot: [mv('zed', 1, 999)],
};
const loadBook = async (a) => ({ address: a, label: '', scam: false, cut: false, list: books[a] || [] });

test('the chain follows the money only after it arrived, in one coin', async () => {
  const trail = new core.MoneyTrail('TON', 'root', { direction: 'out', asset: 'COIN', depth: 4, branches: 4, share: 0.02 }, loadBook);
  await trail.run();
  const names = [...trail.nodes.keys()];
  assert.ok(!names.includes('bob'), 'sent before the money came');
  assert.ok(!names.includes('dan'), 'sent before the money came');
  assert.ok(!names.includes('other'), 'another coin with the same name');
  assert.ok(!names.includes('dust'), 'small change');
  assert.ok(!names.includes('zed'), 'nothing is followed inside an exchange');
  assert.equal(trail.nodes.get('hot').stop, 'service');
  assert.deepEqual(trail.chain('erin').map((s) => s.node.id), ['root', 'alice', 'carol', 'erin']);
  assert.equal(String(trail.edges.find((e) => e.a === 'root' && e.b === 'alice').sum), '950');
  assert.ok(trail.edges.some((e) => e.a === 'alice' && e.b === 'root' && e.back), 'money that came back is shown as a loop');
});

test('depth limits the chain, and a wallet with a crowd of counterparties ends it', async () => {
  const one = new core.MoneyTrail('TON', 'root', { asset: 'COIN', depth: 1 }, loadBook);
  await one.run();
  assert.ok(!one.nodes.has('carol'));
  const crowd = Array.from({ length: 60 }, (_, i) => mv('p' + i, 10, 500));
  const busy = new core.MoneyTrail('TON', 'r', { asset: 'COIN', depth: 3 }, async (a) => ({ address: a, label: '', scam: false, cut: false, list: a === 'r' ? [mv('shop', 100, 1)] : a === 'shop' ? crowd : [] }));
  await busy.run();
  assert.equal(busy.nodes.get('shop').stop, 'busy'); assert.equal(busy.nodes.size, 2);
  await busy.expand(busy.nodes.get('shop'), true);
  assert.ok(busy.nodes.size > 2, 'the user may still open it by hand');
});

test('backwards: only what came in before it left', async () => {
  const led = { me: [mv('src', 100, 50, true)], src: [mv('older', 70, 10, true), mv('later', 90, 80, true)] };
  const trail = new core.MoneyTrail('TON', 'me', { direction: 'in', asset: 'COIN', depth: 3 }, async (a) => ({ address: a, label: '', scam: false, cut: false, list: led[a] || [] }));
  await trail.run();
  assert.ok(trail.nodes.has('older') && !trail.nodes.has('later'));
});

test('the chain as rows, as a drawing and as board cards', async () => {
  const trail = new core.MoneyTrail('TON', 'root', { asset: 'COIN', depth: 4 }, loadBook);
  await trail.run();
  const rows = core.chainRows(trail, 'erin');
  assert.deepEqual(rows.filter((r) => /^Шаг/.test(r[0])).map((r) => r[1]), ['alice', 'carol', 'erin']);
  const { at } = core.trailLayout(trail, 100, 50, 20, 10), spots = [...at.values()];
  for (let i = 0; i < spots.length; i++) for (let j = i + 1; j < spots.length; j++) assert.ok(spots[i].x !== spots[j].x || Math.abs(spots[i].y - spots[j].y) >= 50, 'no two wallets on one spot');
  const cards = core.trailCards(trail, 'now');
  assert.equal(cards.length, trail.nodes.size);
  assert.equal(cards.reduce((n, c) => n + c.links.length, 0), trail.edges.length);
});

test('in a shared ledger the sum of an unknown sender is not invented', () => {
  const out = (a, v) => ({ scriptpubkey_address: a, value: v });
  const list = core.utxoLedger('Bitcoin', 'me', [{ txid: '1', status: { block_time: 5 }, vin: [{ prevout: out('x', 50) }, { prevout: out('y', 60) }], vout: [out('me', 100)] }]);
  assert.deepEqual(list.map((m) => [m.peer, m.in, m.amount]).sort(), [['x', true, null], ['y', true, null]]);
});

test('the network coin is offered before any token', () => {
  const spam = { id: '0xspam', symbol: 'SPAM', decimals: 0 };
  const list = [mv('a', 1, 1, false, '', spam), mv('b', 1, 2, false, '', spam), mv('c', 1, 3)];
  assert.deepEqual(core.assetsOf(list, 'out').map((a) => a.symbol), ['COIN', 'SPAM']);
});

test('import: junk and repeats go, people are split, shared things are found', () => {
  const report = [
    '=== Общая сводка ===', 'Телефон: +7 900 111-22-33', 'Вид: телефон',
    '=== Записи по источникам ===',
    '=== Источник A ===', 'ФИО: Иванов Иван Иванович', 'Телефон: +79001112233', 'Email: ivan@example.com', 'Адрес: нет данных', 'Город: —', 'Дата рождения: 01.02.1990',
    '=== Источник B ===', 'Имя: Иванов Иван', 'Телефон: 8 900 111-22-33', 'Email: IVAN@example.com', 'Адрес: Москва, ул. Ленина, 1',
    '=== Источник C ===', 'ФИО: Петрова Анна', 'Телефон: +79001112233', 'Адрес: Москва, ул. Ленина, 1',
  ].join('\n');
  const d = core.sherlockToData(report);
  assert.equal(d.people.length, 2);
  const ivan = d.people.find((p) => /Иванов/.test(p.name));
  assert.equal(ivan.rows.filter((r) => r[0] === 'Телефон').length, 1);
  assert.equal(ivan.rows.filter((r) => /example\.com/i.test(r[1])).length, 1);
  assert.ok(!ivan.rows.some((r) => /нет данных|^—$/.test(r[1])));
  assert.deepEqual(d.shared.map((s) => s.kind).sort(), ['address', 'phone']);
  assert.ok(d.sections.some((s) => s.title === 'Пересечения'));
  const cards = core.peopleCards(d, 'now');
  assert.ok(cards.length >= 4 && cards[0].links.length === 0 && cards.every((c) => Number.isFinite(c.x) && Number.isFinite(c.y)));
  assert.ok(!core.report('x', d.sections, 'now').includes('в порядке'));
});

test('import: lists in one cell are split, place spellings merge, the summary does not repeat the people', () => {
  const report = ['=== Общая сводка ===', 'Телефон: 79102422697, 79107467317', 'Место рождения: г. воронеж, Rus г. воронеж, г воронеж, Rus воронеж, россия, воронеж',
    '=== Записи по источникам ===', '=== А ===', 'Фамилия: Сныткин', 'Имя: Кирилл', 'Телефон: 79102422697', '=== Б ===', 'ФИО: Гриднева Елена', 'Телефон: 79107467317'].join('\n');
  const d = core.sherlockToData(report);
  assert.equal(d.people.length, 2);
  const all = d.sections.flatMap((s) => s.rows);
  assert.equal(all.filter((r) => /воронеж/i.test(r[1])).length, 1);
  assert.equal(all.filter((r) => r[1] === '+79102422697').length, 1);
  assert.ok(!d.sections.some((s) => s.title === 'Общая сводка'));
});

test('import: documents are named, relatives are linked, a name broken by a space or written in Latin is the same person', () => {
  const report = ['=== Личности (1) ===', 'Иванов Иван Иванович 01.02.1990, 36 лет | Основная личность | Упоминаний: 3',
    '=== Записи по источникам ===', '=== А ===', 'ФИО: Иванов Иван Иванович', 'День рождения: 01.02.1990', 'Паспорт: 2017070951', 'СНИЛС: 16614218758', 'Адрес регистрации: г. Москва, ул. Ленина, 1',
    '=== Б ===', 'ФИО: Ivan Iva Nov', 'Телефон: 79001112233', 'Дата регистрации: 29.05.2020', 'Страна выдачи документа: Россия',
    '=== Родственные связи 2026 ===', 'ФИО: Иванов Иван Иванович', 'Отец: Иванов Пётр Сергеевич', 'Мать: Иванова Мария Сергеевна'].join('\n');
  const d = core.sherlockToData(report);
  assert.equal(d.people.filter((p) => !p.stub).length, 1);
  const rows = d.people[0].rows;
  assert.ok(rows.some((r) => r[0] === 'Паспорт') && rows.some((r) => r[0] === 'СНИЛС'));
  assert.ok(!rows.some((r) => r[0] === 'Адрес' && /\d\d\.\d\d\.\d{4}/.test(r[1])));
  assert.deepEqual(d.relations.map((r) => r.label).sort(), ['мать', 'отец']);
  const cards = core.peopleCards(d, 'now');
  assert.ok(cards.some((c) => c.links.some((l) => l.label === 'отец')));
});

test('import: records of one section are told apart, a ticket for somebody else is a link, logins are dropped', () => {
  const report = ['=== Записи по источникам ===', '=== Билеты ===',
    'Источник записи: a', 'ФИО: Иванов Иван Иванович', 'Телефон: 79001112233', 'Логин: ivan77', 'Время контрольного слова: 12:00', 'ФИО получателя билета: Иванова Мария Петровна', 'Паспорт получателя билета: 4211690790', '',
    'Источник записи: b', 'ФИО: Петров Пётр Петрович', 'Телефон: 79004445566'].join('\n');
  const d = core.sherlockToData(report);
  const ivan = d.people.find((p) => /Иванов Иван/.test(p.name)), petrov = d.people.find((p) => /Петров/.test(p.name)), maria = d.people.find((p) => /Мария/.test(p.name));
  assert.ok(ivan && petrov && maria);
  assert.ok(!ivan.rows.some((r) => /ivan77|12:00/.test(r[1])) && ivan.rows.every((r) => r[1] !== '+79004445566'));
  assert.ok(maria.rows.some((r) => r[0] === 'Паспорт'));
  assert.ok(d.relations.some((r) => r.label === 'получатель билета'));
});

test('a domain that only contains "bank" is not a service; dust is hidden; a deposit address is recognised', () => {
  assert.ok(!core.isService('usesberbank.ton'));
  assert.ok(core.isService('bank.ton') && core.isService('CryptoBot Wallet'));
  const move = (peer, inn, amount) => ({ type: 'TonTransfer', peer, in: inn, amount, name: '' });
  const d = core.withoutDust([move('spam', true, 100000n), move('friend', true, 2000000000n), move('friend', true, 1n)]);
  assert.equal(d.hidden, 1);
  assert.equal(d.senders, 1);
  const dep = core.depositOf('dep', [move('a', true, 40000000000n), move('b', true, 90000000000n), move('hot', false, 129900000000n)]);
  assert.deepEqual(dep.senders.map((s) => s.peer), ['a', 'b']);
  assert.equal(core.depositOf('x', [move('a', true, 10000000000n), move('h1', false, 5000000000n), move('h2', false, 4000000000n)]), null);
});

test('wallet history: summary, money passing through, look-alike addresses, labels across spellings', () => {
  const asset = { id: 'TON', symbol: 'TON', decimals: 9 }, m = (time, inn, peer, amount) => ({ time, in: inn, peer, name: '', scam: false, asset, amount, url: '' });
  const book = { cut: false, scam: false, list: [m(1000, true, 'src', 5000000000n), m(1300, false, 'dst', 4900000000n), m(1400, true, 'spam', 1n)] };
  const brief = core.briefRows(book, 'TON', {});
  assert.ok(brief.some((r) => r[0] === 'Пришло' && r[1].startsWith('5 TON')));
  assert.ok(brief.some((r) => r[0] === 'Транзит') && brief.some((r) => r[0] === 'Спам'));
  assert.match(core.flowRows(book, 'TON', { src: 'касса' })[0][1], /\[касса\].*через 5 мин/);
  assert.equal(core.lookalikesOf('UQABcdef1111zzzz', ['UQABxxxxxxxxzzzz', 'UQABcd999999zzzz']).length, 1);
  assert.equal(core.addressKey('EQDAU_LLUgiUcES5-FjDt1ai0Wl1NqshmeS1oNWG7EATrwwR'), '0:c053f2cb5208947044b9f858c3b756a2d1697536ab2199e4b5a0d586ec4013af');
  assert.equal(core.addressKey('UQDAU_LLUgiUcES5-FjDt1ai0Wl1NqshmeS1oNWG7EATr1HU'), '0:c053f2cb5208947044b9f858c3b756a2d1697536ab2199e4b5a0d586ec4013af');
  assert.ok(core.investigationCards('me', book, 'TON', [], {}, 'now').length === 3);
  const rows = [Object.assign(['a', 'b', undefined, undefined], { seek: 'x' })];
  assert.equal(core.unpackRows(JSON.parse(JSON.stringify(core.packRows(rows))))[0].seek, 'x');
});

test('names of a wallet are followed with their origin, and only the blockchain ones are certain', async () => {
  const walk = await core.nameWalk('addr', { names: async () => ['holder'], page: async () => ({ name: 'nick_two', about: 'see @third_one' }), sites: async (n) => (n === 'nick_two' ? [{ site: 'GitHub', url: 'https://github.com/nick_two' }] : []), github: async () => [] });
  assert.deepEqual(walk.nicks.map((n) => n.nick), ['holder', 'nick_two', 'third_one']);
  assert.equal(walk.finds.filter((f) => f.sure).length, 1);
  assert.ok(core.nameRows(walk).some((r) => r[1].includes('через название страницы @holder')));
  assert.equal(core.nameCards('addr', walk, 'now').length, walk.finds.length + 1);
});
