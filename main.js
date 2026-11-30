'use strict';
// OSINT for Basalt. Built from src/ by build.mjs: edit the sources, not this file.
// A request goes out only after a button is pressed, and each result names where it went.
const { Plugin, ItemView, Modal, Menu, Notice, requestUrl, setIcon } = require('obsidian');

const VIEW = 'basalt-osint';

// ---------------------------------------------------------------- what was typed
const TLD_FILE = /\.(md|txt|png|jpe?g|zip|exe|js|json)$/i;
function detect(raw) {
	let s = String(raw || '').trim();
	if (!s) return { type: 'empty', value: '' };
	const gift = /^(?:https?:\/\/)?(?:t\.me|telegram\.me)\/nft\/([A-Za-z0-9]{2,60}-\d{1,8})\/?(?:\?.*)?$/i.exec(s);
	if (gift) return { type: 'gift', value: gift[1] };
	if (/^(0x)?[0-9a-f]{64}$/i.test(s)) return { type: 'tx', value: s };
	if (/^[a-z0-9][a-z0-9_-]{0,125}\.ton$/i.test(s)) return { type: 'crypto', value: s.toLowerCase() };
	if (/^https?:\/\//i.test(s)) { try { s = new URL(s).hostname; } catch (e) { return { type: 'text', value: s }; } }
	if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return s.split('.').every((n) => +n <= 255) ? { type: 'ip', value: s } : { type: 'text', value: s };
	if (/^[0-9a-f:]+$/i.test(s) && (s.match(/:/g) || []).length >= 2) return { type: 'ip', value: s.toLowerCase() };
	if (/^[^\s@<>()"',;]+@[^\s@]+\.[^\s@.]{2,}$/.test(s)) return { type: 'email', value: s.toLowerCase() };
	if (/^\+[\d\s().-]{7,22}$/.test(s) || /^8[\s(-]*9\d{2}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}$/.test(s)) {
		let d = s.replace(/\D/g, '');
		if (s[0] !== '+') d = '7' + d.slice(1);
		if (d.length >= 7 && d.length <= 15) return { type: 'phone', value: '+' + d };
	}
	if (coinOf(s)) return { type: 'crypto', value: s };
	if (/^@[\w.-]{2,39}$/.test(s)) return { type: 'user', value: s.slice(1) };
	if (!TLD_FILE.test(s) && /^([a-z0-9¡-￿_]([a-z0-9¡-￿_-]{0,61}[a-z0-9¡-￿])?\.)+([a-z¡-￿]{2,63}|xn--[a-z0-9-]+)\.?$/i.test(s)) {
		try { return { type: 'domain', value: new URL('http://' + s.replace(/\.$/, '')).hostname }; } catch (e) { return { type: 'text', value: s }; }
	}
	if (/^[\w.-]{2,39}$/.test(s)) return { type: 'user', value: s };
	return { type: 'text', value: s };
}

// the network of a wallet address, judged by its shape only
function coinOf(s) {
	if (/^([EU]Q|[k0]Q)[A-Za-z0-9_+\/-]{46}$/.test(s) || /^-?[01]:[0-9a-fA-F]{64}$/.test(s) || /^[a-z0-9][a-z0-9_-]{0,125}\.ton$/i.test(s)) return 'TON';
	if (/^(bc1[ac-hj-np-z02-9]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/.test(s)) return 'Bitcoin';
	if (/^0x[0-9a-fA-F]{40}$/.test(s)) return 'Ethereum и совместимые сети';
	if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(s)) return 'Tron';
	if (/^(ltc1[ac-hj-np-z02-9]{11,71}|[LM][1-9A-HJ-NP-Za-km-z]{26,33})$/.test(s)) return 'Litecoin';
	if (/^[1-9A-HJ-NP-Za-km-z]{43,44}$/.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s)) return 'Solana';
	return '';
}

// addresses of home and office networks say nothing in public registries and are not sent anywhere
function isLocalIp(ip) {
	if (ip.includes(':')) {
		const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
		if (mapped) return isLocalIp(mapped[1]);
		return /^(::1?$|::ffff:|64:ff9b:|f[cd]|fe[89ab]|ff)/i.test(ip);
	}
	const [a, b] = ip.split('.').map(Number);
	return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
}

function expandIp6(ip) {
	const [head, tail] = ip.split('::'), h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
	const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
	return groups.map((g) => g.padStart(4, '0')).join('');
}
const reverseNibbles = (ip) => (ip.includes(':') ? expandIp6(ip).split('').reverse().join('.') : ip.split('.').reverse().join('.'));
const reverseName = (ip) => reverseNibbles(ip) + (ip.includes(':') ? '.ip6.arpa' : '.in-addr.arpa');

// ---------------------------------------------------------------- rows
// a result row is [name, value, link, level]; level is 'ok', 'warn', 'bad' or nothing
const row = (name, value, link, level) => [name, String(value), link || undefined, level || undefined];
const STATE = { yes: 'есть', no: 'нет', unknown: 'неизвестно' };
const enc = encodeURIComponent;
const LEVEL_WORD = { ok: 'в порядке', warn: 'внимание', bad: 'проблема' };

// everything that came from outside goes into code spans: a record must not turn into a link, an image or markup
const code = (s) => '`' + (String(s).replace(/[`\r\n|]+/g, ' ').slice(0, 600) || ' ') + '`';
const safeLink = (u) => (typeof u === 'string' && /^https:\/\/[^\s<>`"]+$/.test(u) ? u : '');

function sectionMarkdown(s, heading) {
	const out = [heading + ' ' + s.title, '', 'Источник: ' + s.source, ''];
	if (s.error) out.push('Не получено: ' + code(s.error));
	else if (!s.rows.length) out.push('Ничего не найдено.');
	else for (const [name, value, link, level] of s.rows) out.push('- ' + (level ? '[' + LEVEL_WORD[level] + '] ' : '') + name + ': ' + code(value) + (safeLink(link) && value !== STATE.no ? ' — <' + link + '>' : ''));
	return out.join('\n');
}
function report(subject, sections, when) {
	return ['# OSINT: ' + code(subject), '', 'Собрано ' + when + '.', ...sections.flatMap((s) => ['', sectionMarkdown(s, '##')])].join('\n') + '\n';
}

// the same findings as board cards: the subject first, then a card per source
function boardCards(subject, kind, sections, when, single) {
	if (single) return [{ text: report(subject, sections, when).trim(), w: 460 }];
	const cards = [{ text: '## ' + code(subject) + '\n\n' + kind + ' · ' + when, w: 300, color: '#c98b59' }];
	for (const s of sections) {
		const worst = s.rows.some((r) => r[3] === 'bad') ? '#e5484d' : s.rows.some((r) => r[3] === 'warn') ? '#d6b43c' : '';
		const rows = s.rows.length > 14 ? s.rows.slice(0, 14).concat([['Ещё', 'строк: ' + (s.rows.length - 14) + '. Полный список сохраняется в заметку или «всё в одной карточке»']]) : s.rows;
		cards.push({ text: sectionMarkdown(Object.assign({}, s, { rows }), '###'), w: 380, color: worst, parent: 0 });
	}
	return cards;
}

// the wallet in the middle and a card for each of those it dealt with most
function graphCards(subject, rows, when) {
	const peers = rows.filter((r) => r.peer).slice(0, 24);
	return [{ text: '## ' + code(subject) + '\n\nКошелёк · связи на ' + when, w: 460, color: '#c98b59' }, ...peers.map((r) => ({ text: (r.peer.name ? '**' + r.peer.name.replace(/[^\p{L}\p{N} ._-]+/gu, ' ').slice(0, 60) + '**\n\n' : '') + code(r.peer.address) + '\n\n' + r.peer.text.split('; ').join('\n'), w: 320, color: r.peer.scam ? '#e5484d' : '', parent: 0 }))];
}

// ---------------------------------------------------------------- search queries (nothing is sent until one is opened)
function queries(value, type) {
	const q = '"' + value.replace(/"/g, '') + '"';
	if (type === 'domain') return [
		['Страницы сайта', 'site:' + value],
		['Документы', 'site:' + value + ' (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)'],
		['Входы и панели', 'site:' + value + ' (inurl:login OR inurl:admin OR inurl:signin)'],
		['Листинги папок', 'site:' + value + ' intitle:"index of"'],
		['Упоминания вне сайта', q + ' -site:' + value],
		['Код на GitHub', q + ' site:github.com'],
	];
	return [
		['Точное совпадение', q],
		['Код и разработка', q + ' (site:github.com OR site:gitlab.com OR site:stackoverflow.com)'],
		['Документы', q + ' (filetype:pdf OR filetype:docx)'],
		['Новости и статьи', q + ' (news OR статья OR интервью)'],
	];
}
const ENGINES = [['Google', 'https://www.google.com/search?q='], ['Яндекс', 'https://yandex.ru/search/?text='], ['DuckDuckGo', 'https://duckduckgo.com/?q=']];

// ---------------------------------------------------------------- photo metadata (read from the file on this computer)
function exif(buf) {
	const v = new DataView(buf);
	if (v.byteLength < 12 || v.getUint16(0) !== 0xffd8) throw new Error('это не JPEG');
	let at = 2, tiff = -1;
	while (at + 10 <= v.byteLength && v.getUint8(at) === 0xff) {
		const marker = v.getUint8(at + 1), len = v.getUint16(at + 2);
		if (marker === 0xe1 && v.getUint32(at + 4) === 0x45786966) { tiff = at + 10; break; }
		if (marker === 0xda) break;
		at += 2 + len;
	}
	if (tiff < 0 || tiff + 8 > v.byteLength) return [];
	const le = v.getUint16(tiff) === 0x4949;
	const u16 = (o) => v.getUint16(tiff + o, le), u32 = (o) => v.getUint32(tiff + o, le);
	const SIZE = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8];
	function ifd(offset) {
		const tags = new Map();
		if (!offset || tiff + offset + 2 > v.byteLength) return tags;
		const n = Math.min(u16(offset), 200);
		for (let i = 0; i < n; i++) {
			const e = offset + 2 + i * 12;
			if (tiff + e + 12 > v.byteLength) break;
			const type = u16(e + 2), count = u32(e + 4), size = (SIZE[type] || 0) * count;
			const data = size > 4 ? u32(e + 8) : e + 8;
			if (!size || count > 4096 || tiff + data + size > v.byteLength) continue;
			let val = null;
			if (type === 2) val = new TextDecoder().decode(new Uint8Array(buf, tiff + data, count)).replace(/\0[\s\S]*$/, '').trim();
			else if (type === 3) val = u16(data);
			else if (type === 4) val = u32(data);
			else if (type === 5) val = Array.from({ length: count }, (_, k) => u32(data + k * 8) / (u32(data + k * 8 + 4) || 1));
			if (val !== null) tags.set(u16(e), val);
		}
		return tags;
	}
	const main = ifd(u32(4)), sub = ifd(main.get(0x8769)), gps = ifd(main.get(0x8825)), rows = [];
	const add = (k, val) => { if (val) rows.push(row(k, val)); };
	add('Камера', [main.get(0x010f), main.get(0x0110)].filter(Boolean).join(' '));
	add('Программа', main.get(0x0131));
	add('Снято', sub.get(0x9003) || main.get(0x0132));
	add('Автор', main.get(0x013b));
	const deg = (a, ref) => (Array.isArray(a) && a.length === 3 ? (a[0] + a[1] / 60 + a[2] / 3600) * (/[SW]/.test(ref || '') ? -1 : 1) : null);
	const lat = deg(gps.get(2), gps.get(1)), lon = deg(gps.get(4), gps.get(3));
	if (lat !== null && lon !== null && (lat || lon)) rows.push(row('Координаты', lat.toFixed(6) + ', ' + lon.toFixed(6), 'https://www.openstreetmap.org/?mlat=' + lat.toFixed(6) + '&mlon=' + lon.toFixed(6) + '#map=16/' + lat.toFixed(6) + '/' + lon.toFixed(6), 'warn'));
	return rows;
}

// ---------------------------------------------------------------- public services
// the user's own keys, filled from the settings; each one goes only to the service that issued it
const KEYS = {};
const KEY_HEADERS = { 'api.github.com': ['github', (k) => ({ Authorization: 'Bearer ' + k })], 'tonapi.io': ['tonapi', (k) => ({ Authorization: 'Bearer ' + k })], 'urlscan.io': ['urlscan', (k) => ({ 'API-Key': k })] };
function keyFor(url) {
	let host = ''; try { const u = new URL(url); if (u.protocol === 'https:') host = u.hostname; } catch (e) { return {}; }
	const rule = KEY_HEADERS[host];
	return rule && KEYS[rule[0]] ? rule[1](KEYS[rule[0]]) : {};
}
async function get(url, headers) {
	let timer;
	const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('нет ответа за 25 секунд')), 25000); });
	try {
		const r = await Promise.race([requestUrl({ url, throw: false, headers: Object.assign({ Accept: 'application/json', 'User-Agent': 'Basalt-OSINT' }, keyFor(url), headers) }), late]);
		const text = String(r.text || '');
		let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
		return { status: r.status, json, text };
	} finally { clearTimeout(timer); }
}
const badAnswer = (status) => new Error(status === 429 ? 'слишком много запросов, повторите позже' : 'ответ ' + status);
function expect(r) {
	if (r.status !== 200 || r.json === null) throw badAnswer(r.status);
	return r.json;
}

const DNS_CODE = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };
async function dnsAsk(name, type) {
	const j = expect(await get('https://dns.google/resolve?name=' + enc(name) + '&type=' + type));
	if (j.Status !== 0 && j.Status !== 3) throw new Error('DNS-ошибка ' + j.Status);
	return { signed: !!j.AD, exists: j.Status === 0, records: (j.Answer || []).filter((a) => a.type === DNS_CODE[type]).map((a) => String(a.data)) };
}
const dns = async (name, type) => (await dnsAsk(name, type)).records;
// long TXT records come in quoted pieces
const unquote = (s) => (s.startsWith('"') ? s.replace(/^"|"$/g, '').replace(/"\s+"/g, '') : s);
const txt = async (name) => (await dns(name, 'TXT')).map(unquote);

// ---------------------------------------------------------------- direct requests to a site
// Node's own network, so that redirects, headers and the certificate are seen as they are. A name that leads into the
// home or office network is refused: a made-up domain must not make this computer knock on its own router.
const node = (name) => window.require(name);
function guardedLookup(host, options, callback) {
	node('dns').lookup(host, Object.assign({}, options, { all: true }), (err, list) => {
		if (err) return callback(err);
		const open = list.filter((a) => !isLocalIp(a.address));
		if (!open.length) return callback(new Error('адрес ведёт в локальную сеть, запрос не отправлен'));
		if (options && options.all) return callback(null, open);
		return callback(null, open[0].address, open[0].family);
	});
}

function certRows(cert, authorized, reason, protocol) {
	if (!cert || !cert.subject) return [];
	const days = Math.floor((new Date(cert.valid_to) - Date.now()) / 864e5);
	const names = String(cert.subjectaltname || '').split(',').map((x) => x.trim().replace(/^DNS:/, '')).filter(Boolean);
	return [
		row('Проверка', authorized ? 'сертификат доверенный' : 'не прошла: ' + reason, '', authorized ? 'ok' : 'bad'),
		row('Кому выдан', cert.subject.CN || names[0] || '—'),
		row('Кем выдан', [cert.issuer && cert.issuer.O, cert.issuer && cert.issuer.CN].filter(Boolean).join(', ') || '—'),
		row('Действует до', new Date(cert.valid_to).toISOString().slice(0, 10) + ' (дней: ' + days + ')', '', days < 0 ? 'bad' : days < 15 ? 'warn' : 'ok'),
		row('Версия TLS', protocol || '—', '', /TLSv1(\.1)?$/.test(protocol || '') ? 'warn' : undefined),
		...names.slice(0, 30).map((n) => row('Имя в сертификате', n)),
	];
}

// one request, no redirects followed; at most `limit` bytes of the body are read and the rest is never downloaded
function fetchRaw(url, { method = 'GET', headers = {}, limit = 262144, timeout = 12000 } = {}) {
	return new Promise((resolve, reject) => {
		const u = new URL(url);
		if (u.protocol !== 'https:' && u.protocol !== 'http:') return reject(new Error('такой адрес не поддерживается'));
		const literal = u.hostname.replace(/^\[|\]$/g, '');
		if ((/^[\d.]+$/.test(literal) || literal.includes(':')) && isLocalIp(literal)) return reject(new Error('адрес ведёт в локальную сеть, запрос не отправлен'));
		const lib = node(u.protocol === 'https:' ? 'https' : 'http');
		let done = false, timer = null;
		const finish = (fn, v) => { if (done) return; done = true; clearTimeout(timer); fn(v); };
		const req = lib.request(u, { method, lookup: guardedLookup, agent: false, rejectUnauthorized: false, headers: Object.assign({ 'User-Agent': 'Basalt-OSINT', Accept: '*/*', 'Accept-Encoding': 'identity' }, headers) }, (res) => {
			const s = res.socket, tls = s && typeof s.getPeerCertificate === 'function' ? { cert: s.getPeerCertificate(), authorized: s.authorized, reason: String(s.authorizationError || ''), protocol: s.getProtocol && s.getProtocol() } : null;
			const parts = []; let size = 0;
			const out = () => { finish(resolve, { status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).subarray(0, limit).toString('utf8'), tls, url }); req.destroy(); };
			if (method === 'HEAD' || !limit) return out();
			res.on('data', (c) => { parts.push(c); size += c.length; if (size >= limit) out(); });
			res.on('end', out);
			res.on('error', (e) => finish(reject, e));
		});
		timer = setTimeout(() => { finish(reject, new Error('сайт не ответил за ' + Math.round(timeout / 1000) + ' секунд')); req.destroy(); }, timeout);
		req.on('error', (e) => finish(reject, e));
		req.end();
	});
}

// the same, following up to six redirects and remembering the way
async function follow(url, opts) {
	const chain = [];
	let at = url;
	for (let i = 0; i < 6; i++) {
		const r = await fetchRaw(at, opts);
		chain.push({ url: at, status: r.status });
		if (r.status >= 300 && r.status < 400 && r.headers.location) { at = new URL(r.headers.location, at).toString(); continue; }
		return Object.assign(r, { chain });
	}
	throw new Error('слишком много перенаправлений');
}

async function pool(items, width, job) {
	const out = new Array(items.length);
	let next = 0;
	await Promise.all(Array.from({ length: Math.min(width, items.length) }, async () => {
		while (next < items.length) { const i = next++; out[i] = await job(items[i], i); }
	}));
	return out;
}

// ---------------------------------------------------------------- domains: public registries only, the site itself is not touched
async function dnsRows(domain) {
	const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SOA'];
	const got = await Promise.all(types.map((t) => dns(domain, t)));
	return types.flatMap((t, i) => got[i].map((v) => row(t, t === 'TXT' ? unquote(v) : v)));
}

// what stands between the domain and somebody sending mail in its name
function mailVerdict(spfRecords, dmarcRecords) {
	const out = [];
	const spf = spfRecords.filter((r) => /^v=spf1(\s|$)/i.test(r));
	if (!spf.length) out.push(row('SPF', 'записи нет: отправителя писем не проверить', '', 'bad'));
	else if (spf.length > 1) out.push(row('SPF', 'записей несколько, такая настройка считается ошибкой', '', 'bad'));
	else out.push(row('SPF', spf[0], '', /\s-all\b/.test(spf[0]) ? 'ok' : /\s\+all\b|\s\?all\b/.test(spf[0]) ? 'bad' : 'warn'));
	const d = dmarcRecords.find((r) => /^v=DMARC1/i.test(r));
	if (!d) out.push(row('DMARC', 'записи нет: письма от имени домена легче подделать', '', 'bad'));
	else {
		const p = (/;\s*p\s*=\s*(\w+)/i.exec(d) || [])[1];
		out.push(row('DMARC', d, '', /reject|quarantine/i.test(p || '') ? 'ok' : 'warn'));
	}
	return out;
}
const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'mail', 'dkim', 's1', 's2'];
async function mailRows(domain) {
	const [own, dmarc, sts, rpt] = await Promise.all([txt(domain), txt('_dmarc.' + domain), txt('_mta-sts.' + domain), txt('_smtp._tls.' + domain)]);
	const out = mailVerdict(own, dmarc);
	const keys = await Promise.all(DKIM_SELECTORS.map(async (s) => ((await txt(s + '._domainkey.' + domain)).some((r) => /(^|;)\s*p=[A-Za-z0-9+/]/.test(r)) ? s : null)));
	const found = keys.filter(Boolean);
	out.push(row('DKIM', found.length ? 'найдены селекторы: ' + found.join(', ') : 'среди ' + DKIM_SELECTORS.length + ' частых селекторов не найден (могут быть другие)', '', found.length ? 'ok' : undefined));
	out.push(row('MTA-STS', sts.find((r) => /^v=STSv1/i.test(r)) || 'не объявлен'));
	out.push(row('TLS-RPT', rpt.find((r) => /^v=TLSRPTv1/i.test(r)) || 'не объявлен'));
	return out;
}
async function dnssecRows(domain) {
	const [a, ds, caa] = await Promise.all([dnsAsk(domain, 'A'), dns(domain, 'DS'), dns(domain, 'CAA')]);
	return [
		row('DNSSEC', a.signed ? 'ответы подписаны и проверены' : ds.length ? 'запись DS есть, но подпись не подтверждена' : 'не включён', '', a.signed ? 'ok' : 'warn'),
		row('CAA', caa.length ? 'выпуск сертификатов ограничен' : 'не задан: сертификат может выпустить любой центр', '', caa.length ? 'ok' : 'warn'),
	];
}

const vcardName = (e) => { const f = e && e.vcardArray && e.vcardArray[1] && e.vcardArray[1].find((x) => x[0] === 'fn'); return f ? String(f[3]) : ''; };
function rdapRows(j) {
	const rows = [];
	const add = (k, v) => { if (v) rows.push(row(k, v)); };
	add('Имя', j.ldhName || j.name);
	add('Диапазон', j.startAddress && j.startAddress + ' – ' + j.endAddress);
	add('Страна', j.country);
	for (const e of j.entities || []) if ((e.roles || []).some((r) => r === 'registrar' || r === 'registrant')) add((e.roles || []).includes('registrar') ? 'Регистратор' : 'Владелец', vcardName(e) || e.handle);
	const NAMES = { registration: 'Зарегистрирован', expiration: 'Оплачен до', 'last changed': 'Изменён' };
	for (const ev of j.events || []) if (NAMES[ev.eventAction]) add(NAMES[ev.eventAction], String(ev.eventDate).slice(0, 10));
	add('Статус', (j.status || []).join(', '));
	add('NS', (j.nameservers || []).map((n) => n.ldhName).filter(Boolean).join(', '));
	return rows;
}
async function rdap(kind, value) {
	const r = await get('https://rdap.org/' + kind + '/' + enc(value));
	if (r.status === 404) throw new Error('в реестре RDAP записи нет (не все зоны его поддерживают)');
	return rdapRows(expect(r));
}

// only names that really sit under the domain
function under(names, domain) {
	const out = new Set();
	for (const n of names) {
		const h = String(n || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
		if (h !== domain && h.endsWith('.' + domain) && /^[a-z0-9_.-]+$/.test(h)) out.add(h);
	}
	return [...out];
}
const subdomains = (crt, domain) => under(crt.flatMap((c) => String(c.name_value || '').split('\n')), domain).sort();
const SUB_SOURCES = [
	['crt.sh', async (d) => subdomains(expect(await get('https://crt.sh/?q=' + enc('%.' + d) + '&output=json')), d)],
	['CertSpotter', async (d) => under(expect(await get('https://api.certspotter.com/v1/issuances?domain=' + enc(d) + '&include_subdomains=true&expand=dns_names')).flatMap((c) => c.dns_names || []), d)],
	['HackerTarget', async (d) => { const r = await get('https://api.hackertarget.com/hostsearch/?q=' + enc(d)); if (r.status !== 200 || /API count exceeded|^error/i.test(r.text)) throw badAnswer(r.status === 200 ? 429 : r.status); return under(r.text.split('\n').map((l) => l.split(',')[0]), d); }],
];
// three sources are asked together; the list stands as long as one of them answered, and says which did not
async function allSubdomains(domain) {
	const got = await Promise.all(SUB_SOURCES.map(async ([n, f]) => { try { return { n, list: await f(domain) }; } catch (e) { return { n, error: e.message }; } }));
	if (got.every((g) => g.error)) throw new Error(got.map((g) => g.n + ': ' + g.error).join('; '));
	const names = [...new Set(got.flatMap((g) => g.list || []))].sort();
	return { names, silent: got.filter((g) => g.error).map((g) => g.n + ' (' + g.error + ')') };
}
async function subdomainRows(domain) {
	const { names, silent } = await allSubdomains(domain);
	const rows = names.slice(0, 500).map((h) => row('Имя', h));
	if (names.length > 500) rows.push(row('Ещё', names.length - 500));
	if (silent.length) rows.push(row('Не ответили', silent.join('; '), '', 'warn'));
	return rows;
}

async function waybackRows(domain) {
	const j = expect(await get('https://archive.org/wayback/available?url=' + enc(domain)));
	const s = j.archived_snapshots && j.archived_snapshots.closest;
	const rows = [];
	if (s) rows.push(row('Последняя копия', String(s.timestamp).replace(/^(\d{4})(\d\d)(\d\d).*/, '$1-$2-$3'), String(s.url).replace(/^http:/, 'https:').replace(/[<>\s]/g, '')));
	rows.push(row('Все копии', 'календарь архива', 'https://web.archive.org/web/*/' + enc(domain)));
	return rows;
}

async function urlscanRows(domain) {
	const j = expect(await get('https://urlscan.io/api/v1/search/?q=' + enc('page.domain:' + domain) + '&size=10'));
	return (j.results || []).map((x) => row(String((x.task && x.task.time) || '').slice(0, 10), (x.page && [x.page.url, x.page.ip, x.page.server].filter(Boolean).join(' · ')) || '—', 'https://urlscan.io/result/' + String((x.task && x.task.uuid) || x._id).replace(/[^\w-]/g, '') + '/'));
}

async function urlhausRows(domain, key) {
	const r = await requestUrl({ url: 'https://urlhaus-api.abuse.ch/v1/host/', method: 'POST', throw: false, headers: { 'Auth-Key': key }, contentType: 'application/x-www-form-urlencoded', body: 'host=' + enc(domain) });
	if (r.status === 401 || r.status === 403) throw new Error('ключ URLhaus не принят');
	if (r.status !== 200) throw badAnswer(r.status);
	const j = JSON.parse(r.text);
	if (j.query_status === 'no_results') return [row('URLhaus', 'в базе вредоносных адресов не значится', '', 'ok')];
	return [row('URLhaus', 'в базе есть вредоносные адреса: ' + (j.url_count || (j.urls || []).length), String(j.urlhaus_reference || '').replace(/[<>\s]/g, ''), 'bad'), ...(j.urls || []).slice(0, 20).map((u) => row(u.url_status || 'адрес', u.url, '', 'warn'))];
}

// the addresses the name points to, and what Shodan's free index already knows about them
async function hostRows(domain) {
	const ips = (await dns(domain, 'A')).filter((ip) => !isLocalIp(ip)).slice(0, 4);
	const rows = [];
	for (const ip of ips) {
		rows.push(row('Адрес', ip));
		for (const r of await internetDbRows(ip)) rows.push(r);
	}
	return rows;
}

// where else the world knows this domain: its place among the most visited and the browsers' built-in HTTPS list
async function standingRows(domain) {
	const [rank, hsts] = await Promise.all([get('https://tranco-list.eu/api/ranks/domain/' + enc(domain)).catch(() => null), get('https://hstspreload.org/api/v2/status?domain=' + enc(domain)).catch(() => null)]);
	const rows = [];
	const place = rank && rank.json && rank.json.ranks && rank.json.ranks[0];
	rows.push(row('Рейтинг Tranco', place ? 'место ' + place.rank + ' (' + place.date + ')' : rank && rank.status === 200 ? 'в миллион самых посещаемых не входит' : 'не получено'));
	rows.push(row('HSTS preload', hsts && hsts.json ? (hsts.json.status === 'preloaded' ? 'в списке браузеров: только HTTPS' : 'не в списке: ' + hsts.json.status) : 'не получено', 'https://hstspreload.org/?domain=' + enc(domain)));
	return rows;
}

// TXT records give away which services the owner has connected
const SERVICES = [[/^google-site-verification=/i, 'Google (Search Console / Workspace)'], [/^yandex-verification:/i, 'Яндекс Вебмастер'], [/^MS=ms/i, 'Microsoft 365'], [/^facebook-domain-verification=/i, 'Meta Business'], [/^apple-domain-verification=/i, 'Apple'], [/^atlassian-domain-verification=/i, 'Atlassian'], [/^docusign=/i, 'DocuSign'], [/^adobe-idp-site-verification=|^adobe-sign-verification=/i, 'Adobe'], [/^stripe-verification=/i, 'Stripe'], [/^zoom[-_]?(domain[-_])?verification|^ZOOM_verify/i, 'Zoom'], [/^slack-domain-verification=/i, 'Slack'], [/^notion[-_]domain[-_]verification/i, 'Notion'], [/^openai-domain-verification=/i, 'OpenAI'], [/^anthropic-domain-verification/i, 'Anthropic'], [/^github-|^_github/i, 'GitHub'], [/^mailru-(domain|verification):?/i, 'Mail.ru'], [/include:_spf\.google\.com/i, 'почта Google'], [/include:spf\.protection\.outlook\.com/i, 'почта Microsoft'], [/include:_spf\.yandex\.net/i, 'почта Яндекса'], [/include:.*sendgrid\.net/i, 'SendGrid'], [/include:.*mailgun\.org/i, 'Mailgun'], [/include:.*mcsv\.net/i, 'Mailchimp'], [/include:.*amazonses\.com/i, 'Amazon SES'], [/include:.*zendesk\.com/i, 'Zendesk']];
function servicesIn(records) {
	const out = new Map();
	for (const r of records) for (const [re, name] of SERVICES) if (re.test(r) && !out.has(name)) out.set(name, row('Сервис', name));
	return [...out.values()];
}
const serviceRows = async (domain) => servicesIn(await txt(domain));

async function neighbourRows(ip) {
	const r = await get('https://api.hackertarget.com/reverseiplookup/?q=' + enc(ip));
	if (r.status !== 200 || /API count exceeded|^error/i.test(r.text)) throw badAnswer(r.status === 200 ? 429 : r.status);
	if (/no (dns )?(a )?records? found/i.test(r.text)) return [];
	const names = [...new Set(r.text.split('\n').map((x) => x.trim().toLowerCase()).filter((x) => /^[a-z0-9_.-]+\.[a-z0-9-]+$/.test(x)))];
	const rows = names.slice(0, 300).map((n) => row('Имя', n));
	if (names.length > 300) rows.push(row('Ещё', names.length - 300));
	return rows;
}
async function domainNeighbourRows(domain) {
	const ip = (await dns(domain, 'A')).find((x) => !isLocalIp(x));
	if (!ip) return [];
	return (await neighbourRows(ip)).filter((r) => r[1] !== domain);
}

// names that a stranger could pass off as this one: a typo, a missing or doubled letter, a similar sign, another zone
function lookalikes(domain) {
	const parts = domain.split('.'), zone = parts.slice(1).join('.'), name = parts[0], out = new Set();
	const add = (n, z = zone) => { if (n && /^[a-z0-9-]+$/.test(n) && !/^-|-$/.test(n)) out.add(n + '.' + z); };
	for (const z of ['com', 'net', 'org', 'ru', 'info', 'online', 'site', 'xyz', 'top', 'app', 'io', 'co', 'shop']) add(name, z);
	for (let i = 0; i < name.length; i++) {
		add(name.slice(0, i) + name.slice(i + 1));
		add(name.slice(0, i) + name[i] + name.slice(i));
		if (i < name.length - 1) add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2));
		const like = { o: '0', 0: 'o', l: '1', 1: 'l', i: '1', e: '3', a: '4', s: '5', m: 'rn', w: 'vv' }[name[i]];
		if (like) add(name.slice(0, i) + like + name.slice(i + 1));
	}
	for (const w of ['login', 'secure', 'support', 'pay']) { add(name + '-' + w); add(w + '-' + name); }
	out.delete(domain);
	return [...out].slice(0, 90);
}
async function lookalikeRows(domain) {
	const list = lookalikes(domain);
	let failed = 0;
	const found = await pool(list, 8, async (name) => { try { const ips = await dns(name, 'A'); return ips.length ? row(name, 'зарегистрирован и отвечает: ' + ips.slice(0, 2).join(', '), '', 'warn') : null; } catch (e) { failed++; return null; } });
	const rows = found.filter(Boolean);
	rows.push(row('Проверено', list.length + ' похожих имён' + (failed ? ', без ответа: ' + failed : '') + '. Занятое имя ещё не значит, что оно чужое или вредное'));
	return rows;
}

async function routingRows(ip) {
	const ask = async (call, resource) => (await get('https://stat.ripe.net/data/' + call + '/data.json?resource=' + enc(resource))).json;
	const [net, abuse] = await Promise.all([ask('network-info', ip), ask('abuse-contact-finder', ip)]);
	const rows = [], d = (net && net.data) || {};
	if (d.prefix) rows.push(row('Префикс', d.prefix));
	for (const asn of (d.asns || []).slice(0, 3)) {
		const o = await ask('as-overview', 'AS' + asn);
		rows.push(row('Автономная система', 'AS' + asn + (o && o.data && o.data.holder ? ' · ' + o.data.holder : ''), 'https://bgp.he.net/AS' + Number(asn)));
	}
	for (const mail of ((abuse && abuse.data && abuse.data.abuse_contacts) || []).slice(0, 4)) rows.push(row('Куда жаловаться', mail));
	return rows;
}

const DISPOSABLE = new Set('10minutemail.com 10minutemail.net 1secmail.com 1secmail.net 1secmail.org 20minutemail.com 33mail.com anonbox.net burnermail.io byom.de discard.email discardmail.com dispostable.com dropmail.me emailondeck.com fakeinbox.com fakemail.net getairmail.com getnada.com grr.la guerrillamail.biz guerrillamail.com guerrillamail.de guerrillamail.net guerrillamail.org inboxkitten.com mail.tm mailcatch.com maildrop.cc mailinator.com mailinator.net mailnesia.com mailsac.com mintemail.com mohmal.com mytemp.email nada.email sharklasers.com spam4.me spambox.us spamgourmet.com temp-mail.io temp-mail.org tempail.com tempinbox.com tempmail.dev tempmail.net tempmailo.com throwawaymail.com tmpmail.net tmpmail.org trash-mail.com trashmail.com trashmail.de trashmail.net wegwerfmail.de yopmail.com yopmail.fr yopmail.net'.split(' '));
function isDisposable(domain) {
	const parts = domain.split('.');
	return parts.some((_, i) => i < parts.length - 1 && DISPOSABLE.has(parts.slice(i).join('.')));
}
const disposableRow = (domain) => (isDisposable(domain) ? row('Одноразовая почта', 'домен из списка одноразовых сервисов', '', 'warn') : row('Одноразовая почта', 'в коротком встроенном списке (' + DISPOSABLE.size + ' доменов) не найден'));

// ---------------------------------------------------------------- the site itself: an ordinary visit, on a button
const header = (r, name) => { const v = r.headers[name]; return Array.isArray(v) ? v.join(', ') : v || ''; };
const pageTitle = (html) => ((/<title[^>]*>([\s\S]{0,300}?)<\/title>/i.exec(html) || [])[1] || '').replace(/\s+/g, ' ').trim();

// one front page is enough for both the "answer" and the "protection" cards
function frontPage(ctx, domain) {
	if (!ctx.front) { ctx.front = follow('https://' + domain + '/', { limit: 524288 }); ctx.front.catch(() => { ctx.front = null; }); }
	return ctx.front;
}

const TECH = [
	['WordPress', /wp-content\/|wp-includes\//i], ['1C-Битрикс', /\/bitrix\/(js|templates)\//i], ['Tilda', /tildacdn\.|data-tilda/i], ['Joomla', /content="Joomla/i], ['Drupal', /Drupal\.settings|sites\/default\/files/i],
	['Shopify', /cdn\.shopify\.com/i], ['Wix', /static\.wixstatic\.com/i], ['Next.js', /\/_next\/static\//i], ['Nuxt', /\/_nuxt\//i], ['React', /data-reactroot|react(-dom)?(\.production)?(\.min)?\.js/i], ['Vue', /data-v-[0-9a-f]{8}|vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js/i],
	['jQuery', /jquery[-.\d]*(\.min)?\.js/i], ['Bootstrap', /bootstrap[-.\d]*(\.min)?\.(js|css)/i], ['Google Analytics', /googletagmanager\.com|google-analytics\.com/i], ['Яндекс Метрика', /mc\.yandex\.ru\/metrika/i], ['Cloudflare Turnstile', /challenges\.cloudflare\.com/i], ['reCAPTCHA', /google\.com\/recaptcha/i],
];
async function answerRows(ctx, domain) {
	const r = await frontPage(ctx, domain);
	const rows = r.chain.map((c, i) => row(i ? 'Переход' : 'Запрос', c.status + ' ' + c.url));
	const title = pageTitle(r.body);
	if (title) rows.push(row('Заголовок', title));
	for (const [label, name] of [['Сервер', 'server'], ['Движок', 'x-powered-by'], ['Тип', 'content-type'], ['Через', 'via']]) if (header(r, name)) rows.push(row(label, header(r, name)));
	const hay = r.body + '\n' + header(r, 'set-cookie');
	for (const [name, re] of TECH) if (re.test(hay)) rows.push(row('Технология', name));
	if (header(r, 'cf-ray')) rows.push(row('Технология', 'Cloudflare'));
	try {
		const plain = await follow('http://' + domain + '/', { limit: 0 });
		const secure = new URL(plain.chain[plain.chain.length - 1].url).protocol === 'https:';
		rows.push(row('HTTP → HTTPS', secure ? 'перенаправляет на защищённый адрес' : 'страница открывается без шифрования', '', secure ? 'ok' : 'bad'));
	} catch (e) { rows.push(row('HTTP → HTTPS', 'по HTTP не отвечает')); }
	return rows;
}

// judged from the headers of one answer
function protection(headers, secure) {
	const h = (n) => { const v = headers[n]; return Array.isArray(v) ? v.join(', ') : v || ''; };
	const csp = h('content-security-policy'), out = [];
	const need = (name, value, level, missing) => out.push(value ? row(name, value, '', 'ok') : row(name, missing, '', level));
	if (secure) {
		const hsts = h('strict-transport-security'), age = +((/max-age\s*=\s*"?(\d+)/i.exec(hsts) || [])[1] || 0);
		out.push(!hsts ? row('HSTS', 'нет: браузер можно увести на незашифрованный адрес', '', 'warn') : row('HSTS', hsts, '', age >= 15552000 ? 'ok' : 'warn'));
	}
	out.push(!csp ? row('Content-Security-Policy', 'нет', '', 'warn') : row('Content-Security-Policy', csp, '', /script-src[^;]*'unsafe-(inline|eval)'/i.test(csp) && !/nonce-|sha256-/i.test(csp) ? 'warn' : 'ok'));
	need('Защита от вставки во фрейм', h('x-frame-options') || (/frame-ancestors/i.test(csp) ? 'frame-ancestors в CSP' : ''), 'warn', 'нет');
	need('X-Content-Type-Options', h('x-content-type-options'), 'warn', 'нет');
	need('Referrer-Policy', h('referrer-policy'), undefined, 'не задан');
	need('Permissions-Policy', h('permissions-policy'), undefined, 'не задан');
	const cookies = [].concat(headers['set-cookie'] || []);
	for (const c of cookies.slice(0, 20)) {
		const name = c.split('=')[0].trim(), missing = [['Secure', /;\s*secure\b/i], ['HttpOnly', /;\s*httponly\b/i], ['SameSite', /;\s*samesite=/i]].filter(([, re]) => !re.test(c)).map(([n]) => n);
		out.push(row('Cookie ' + name, missing.length ? 'без ' + missing.join(', ') : 'все три флага на месте', '', missing.length ? 'warn' : 'ok'));
	}
	if (/\/\d/.test(h('server'))) out.push(row('Версия сервера', 'видна всем: ' + h('server'), '', 'warn'));
	return out;
}
async function protectionRows(ctx, domain) {
	const r = await frontPage(ctx, domain), rows = protection(r.headers, true);
	const good = rows.filter((x) => x[3] === 'ok').length, judged = rows.filter((x) => x[3]).length;
	return [row('Итог', good + ' из ' + judged + ' проверок пройдено', '', good === judged ? 'ok' : good * 2 >= judged ? 'warn' : 'bad'), ...rows];
}

async function tlsRows(ctx, domain) {
	const r = await fetchRaw('https://' + domain + '/', { method: 'HEAD' });
	return r.tls ? certRows(r.tls.cert, r.tls.authorized, r.tls.reason, r.tls.protocol) : [];
}

async function publicFileRows(ctx, domain) {
	const rows = [];
	const read = async (path, limit) => { try { const r = await follow('https://' + domain + path, { limit }); return r.status === 200 && !/text\/html/i.test(header(r, 'content-type')) ? r.body : null; } catch (e) { return null; } };
	const [wellKnown, root, robots, sitemap, humans] = await Promise.all([read('/.well-known/security.txt', 16384), read('/security.txt', 16384), read('/robots.txt', 65536), read('/sitemap.xml', 131072), read('/humans.txt', 4096)]);
	await frontPage(ctx, domain);
	const sec = wellKnown || root;
	if (sec && /^\s*contact\s*:/im.test(sec)) {
		rows.push(row('security.txt', wellKnown ? 'есть в .well-known' : 'есть в корне сайта', 'https://' + domain + (wellKnown ? '/.well-known/security.txt' : '/security.txt'), 'ok'));
		for (const line of sec.split('\n')) { const m = /^\s*(contact|expires|policy|encryption|preferred-languages)\s*:\s*(.+)$/i.exec(line); if (m) rows.push(row(m[1], m[2].trim())); }
	} else rows.push(row('security.txt', 'нет: непонятно, куда сообщать об уязвимости'));
	if (robots) {
		rows.push(row('robots.txt', 'есть', 'https://' + domain + '/robots.txt'));
		const hidden = [...new Set([...robots.matchAll(/^\s*disallow\s*:\s*(\S+)/gim)].map((m) => m[1]))];
		for (const p of hidden.slice(0, 30)) rows.push(row('Закрыт от поиска', p));
		for (const m of [...robots.matchAll(/^\s*sitemap\s*:\s*(\S+)/gim)].slice(0, 5)) rows.push(row('Карта сайта', m[1]));
	} else rows.push(row('robots.txt', 'нет'));
	if (sitemap && /<(urlset|sitemapindex)/i.test(sitemap)) rows.push(row('sitemap.xml', 'адресов в начале файла: ' + (sitemap.match(/<loc>/gi) || []).length, 'https://' + domain + '/sitemap.xml'));
	if (humans) rows.push(row('humans.txt', 'есть', 'https://' + domain + '/humans.txt'));
	return rows;
}

// ---------------------------------------------------------------- audit: only for your own site or with the owner's permission
// A finding is the fact that a file is reachable. What is in it is looked at only to tell a real file from a
// "not found" page; it is not shown and not kept.
const PATHS = [
	['/.env', (b) => /^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(b), 'файл настроек с паролями и ключами'],
	['/.git/HEAD', (b) => /^ref: refs\//.test(b), 'папка .git: можно скачать исходный код и историю'],
	['/.git/config', (b) => /^\[core\]/m.test(b), 'настройки репозитория'],
	['/.svn/wc.db', (b) => b.startsWith('SQLite format 3'), 'служебная база Subversion'],
	['/.DS_Store', (b) => b.slice(4, 8) === 'Bud1', 'список файлов папки с macOS'],
	['/wp-config.php.bak', (b) => /DB_PASSWORD/.test(b), 'копия настроек WordPress'],
	['/config.php.bak', (b) => /<\?php/.test(b), 'копия настроек PHP'],
	['/backup.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/dump.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/backup.zip', (b) => b.startsWith('PK\u0003\u0004'), 'архив с резервной копией'],
	['/phpinfo.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'страница phpinfo с настройками сервера'],
	['/server-status', (b) => /Apache Server Status/i.test(b), 'статус сервера Apache'],
	['/actuator/env', (b) => /"propertySources"/.test(b), 'настройки приложения Spring'],
	['/actuator/health', (b) => /"status"\s*:\s*"(UP|DOWN)"/.test(b), 'служебная проверка Spring'],
	['/swagger.json', (b) => /"(swagger|openapi)"\s*:/.test(b), 'описание API'],
	['/openapi.json', (b) => /"openapi"\s*:/.test(b), 'описание API'],
	['/.htpasswd', (b) => /^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\})/m.test(b), 'файл с хэшами паролей'],
];
const MINOR = /health|swagger|openapi|DS_Store/;
async function exposedRows(ctx, domain) {
	let answered = 0;
	const found = await pool(PATHS, 4, async ([path, real, what]) => {
		try {
			const r = await fetchRaw('https://' + domain + path, { limit: 4096 });
			answered++;
			return r.status === 200 && real(r.body) ? row(path, what, 'https://' + domain + path, MINOR.test(path) ? 'warn' : 'bad') : null;
		} catch (e) { return null; }
	});
	if (!answered) throw new Error('сайт не ответил ни на один запрос');
	const rows = found.filter(Boolean);
	return rows.length ? rows : [row('Служебные файлы', 'из ' + PATHS.length + ' частых путей открытых не найдено (ответов: ' + answered + ')', '', 'ok')];
}

const SECRETS = [
	['Ключ Google API', /AIza[0-9A-Za-z_-]{35}/g, 'warn'], ['Токен GitHub', /\b(gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})/g, 'bad'], ['Ключ доступа AWS', /\bAKIA[0-9A-Z]{16}\b/g, 'bad'],
	['Секретный ключ Stripe', /\bsk_live_[0-9A-Za-z]{20,}/g, 'bad'], ['Токен Slack', /\bxox[baprs]-[0-9A-Za-z-]{20,}/g, 'bad'], ['Токен Telegram-бота', /\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b/g, 'bad'],
	['Ключ SendGrid', /\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b/g, 'bad'], ['Приватный ключ', /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g, 'bad'], ['Ключ OpenAI', /\bsk-(proj-)?[0-9A-Za-z_-]{40,}/g, 'bad'],
];
// enough to find the key in the owner's code, not enough to use it
const mask = (s) => s.slice(0, 6) + '…' + ' (' + s.length + ' символов)';
function secretsIn(text) {
	const out = [];
	for (const [name, re, level] of SECRETS) for (const v of new Set(text.match(re) || [])) out.push({ name, level, shown: mask(v) });
	return out;
}
// only scripts served by the checked domain: a permission for one site does not cover somebody else's server
function ownScripts(html, base, domain) {
	const out = new Set();
	for (const m of html.matchAll(/<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']/gi)) {
		try { const u = new URL(m[1], base); if (/^https?:$/.test(u.protocol) && (u.hostname === domain || u.hostname.endsWith('.' + domain))) out.add(u.toString()); } catch (e) { /* not an address */ }
	}
	return [...out];
}
async function scriptKeyRows(ctx, domain) {
	const front = await frontPage(ctx, domain), base = front.chain[front.chain.length - 1].url;
	const scripts = ownScripts(front.body, base, domain).slice(0, 25);
	const rows = secretsIn(front.body).map((s) => row(s.name, s.shown + ' в коде главной страницы', base, s.level));
	let read = 0;
	await pool(scripts, 4, async (url) => {
		try { const r = await follow(url, { limit: 3 * 1048576, timeout: 20000 }); if (r.status !== 200) return; read++; for (const s of secretsIn(r.body)) rows.push(row(s.name, s.shown + ' в ' + new URL(url).pathname, url, s.level)); } catch (e) { /* one script less */ }
	});
	return rows.length ? rows : [row('Ключи в коде', 'не найдены; прочитано своих скриптов: ' + read + ' из ' + scripts.length, '', 'ok')];
}

async function corsRows(ctx, domain) {
	const probe = 'https://cors-check.invalid';
	const r = await follow('https://' + domain + '/', { limit: 0, headers: { Origin: probe } });
	const allow = header(r, 'access-control-allow-origin'), creds = /true/i.test(header(r, 'access-control-allow-credentials'));
	if (allow === probe) return [row('CORS', creds ? 'сайт пускает любой чужой адрес вместе с cookie пользователя' : 'сайт повторяет любой присланный адрес', '', creds ? 'bad' : 'warn')];
	if (allow === 'null') return [row('CORS', 'разрешён источник null', '', 'warn')];
	if (allow === '*') return [row('CORS', 'главная страница открыта для чтения с любых сайтов (без cookie)', '', 'warn')];
	return [row('CORS', allow ? 'разрешён только ' + allow : 'чужим сайтам главная страница не открыта', '', 'ok')];
}
async function methodRows(ctx, domain) {
	const r = await fetchRaw('https://' + domain + '/', { method: 'OPTIONS', limit: 0 });
	const allow = header(r, 'allow') || header(r, 'access-control-allow-methods');
	if (!allow) return [row('Методы', 'сервер их не перечисляет')];
	return [row('Методы', allow, '', /\b(PUT|DELETE|TRACE|CONNECT)\b/i.test(allow) ? 'warn' : 'ok')];
}

// a name that points to a hosting service where nobody holds it any more can be claimed by a stranger
const TAKEOVER = [
	['GitHub Pages', /\.github\.io$/, "There isn't a GitHub Pages site here"], ['Amazon S3', /\.s3[.-][a-z0-9.-]*amazonaws\.com$|\.s3\.amazonaws\.com$/, 'NoSuchBucket'], ['Heroku', /\.(herokuapp|herokudns)\.com$/, 'No such app'],
	['Shopify', /\.myshopify\.com$/, 'Sorry, this shop is currently unavailable'], ['Surge', /\.surge\.sh$/, 'project not found'], ['Fastly', /\.fastly\.net$/, 'Fastly error: unknown domain'], ['Tumblr', /\.tumblr\.com$/, "Whatever you were looking for doesn't currently exist"],
	['Bitbucket', /\.bitbucket\.io$/, 'Repository not found'], ['Ghost', /\.ghost\.io$/, 'The thing you were looking for is no longer here'], ['Zendesk', /\.zendesk\.com$/, 'Help Center Closed'], ['Azure', /\.(azurewebsites|cloudapp|trafficmanager|blob\.core\.windows)\.(net|com)$/, ''],
];
async function takeoverRows(ctx, domain) {
	const { names, silent } = await allSubdomains(domain);
	const list = [domain, ...names].slice(0, 80);
	const found = await pool(list, 6, async (host) => {
		try {
			const target = ((await dns(host, 'CNAME'))[0] || '').replace(/\.$/, '').toLowerCase();
			const svc = target && TAKEOVER.find(([, re]) => re.test(target));
			if (!svc) return null;
			const gone = !(await dnsAsk(target, 'A')).exists;
			let marker = false;
			if (!gone && svc[2]) { try { marker = (await follow('http://' + host + '/', { limit: 32768 })).body.includes(svc[2]); } catch (e) { /* no page */ } }
			if (gone) return row(host, 'ведёт на ' + target + ' (' + svc[0] + '), а такого имени больше нет', '', 'bad');
			return marker ? row(host, 'ведёт на ' + target + ': ' + svc[0] + ' отвечает, что такой страницы никто не занял', '', 'bad') : null;
		} catch (e) { return null; }
	});
	const rows = found.filter(Boolean);
	if (!rows.length) rows.push(row('Перехват поддоменов', 'признаков не найдено; проверено имён: ' + list.length + (names.length + 1 > list.length ? ' из ' + (names.length + 1) : ''), '', 'ok'));
	if (silent.length) rows.push(row('Список имён неполный', silent.join('; '), '', 'warn'));
	return rows;
}

// ---------------------------------------------------------------- addresses
async function geoRows(ip) {
	const j = expect(await get('https://ipwho.is/' + enc(ip)));
	if (j.success === false) throw new Error(String(j.message || 'нет данных'));
	const c = j.connection || {}, rows = [];
	const add = (k, v, l) => { if (v) rows.push(row(k, v, l)); };
	add('Страна', j.country);
	add('Город', [j.city, j.region].filter(Boolean).join(', '));
	add('Провайдер', c.isp);
	add('Организация', c.org);
	add('Автономная система', c.asn && 'AS' + c.asn, c.asn && 'https://bgp.he.net/AS' + Number(c.asn));
	add('Часовой пояс', j.timezone && j.timezone.id);
	if (typeof j.latitude === 'number') add('На карте (примерно)', j.latitude + ', ' + j.longitude, 'https://www.openstreetmap.org/?mlat=' + Number(j.latitude) + '&mlon=' + Number(j.longitude) + '#map=9/' + Number(j.latitude) + '/' + Number(j.longitude));
	return rows;
}

async function internetDb(ip) {
	const r = await get('https://internetdb.shodan.io/' + enc(ip));
	if (r.status === 404) return null;
	return expect(r);
}
const nvd = (id) => 'https://nvd.nist.gov/vuln/detail/' + id.replace(/[^A-Z0-9-]/gi, '');
async function internetDbRows(ip) {
	const j = await internetDb(ip);
	if (!j) return [row('Shodan', 'об этом адресе записей нет')];
	const rows = [];
	if ((j.ports || []).length) rows.push(row('Открытые порты', j.ports.join(', ')));
	for (const h of (j.hostnames || []).slice(0, 20)) rows.push(row('Имя', h));
	if ((j.cpes || []).length) rows.push(row('Программы', j.cpes.join(', ')));
	if ((j.tags || []).length) rows.push(row('Метки', j.tags.join(', ')));
	if ((j.vulns || []).length) rows.push(row('Возможные уязвимости', j.vulns.length + ' (по версиям программ, не проверены)', '', 'warn'));
	return rows;
}
// how likely each of those vulnerabilities is to be used in an attack, the likeliest first
async function epssRows(ip) {
	const j = await internetDb(ip), ids = ((j && j.vulns) || []).filter((v) => /^CVE-\d{4}-\d+$/.test(v)).slice(0, 80);
	if (!ids.length) return [];
	const e = expect(await get('https://api.first.org/data/v1/epss?cve=' + ids.join(',')));
	const score = new Map((e.data || []).map((d) => [d.cve, +d.epss]));
	return ids.sort((a, b) => (score.get(b) || 0) - (score.get(a) || 0)).slice(0, 25).map((id) => { const s = score.get(id); return row(id, s === undefined ? 'оценки EPSS нет' : 'вероятность атаки за 30 дней: ' + (s * 100).toFixed(1) + '%', nvd(id), s >= 0.5 ? 'bad' : s >= 0.05 ? 'warn' : undefined); });
}

const BLOCKLISTS = [['Spamhaus ZEN', 'zen.spamhaus.org'], ['SpamCop', 'bl.spamcop.net'], ['Barracuda', 'b.barracudacentral.org'], ['PSBL', 'psbl.surriel.com']];
// answers in 127.255.0.0/16 mean "your resolver may not ask", which is neither listed nor clean
function listing(answers) {
	if (answers.some((a) => a.startsWith('127.255.'))) return 'refused';
	return answers.some((a) => a.startsWith('127.')) ? 'listed' : 'clean';
}
// the lists refuse big public resolvers, so they are asked through the resolver of this computer
function systemResolve(name) {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error('нет ответа')), 8000);
		node('dns').lookup(name, { family: 4, all: true }, (err, list) => { clearTimeout(timer); if (!err) resolve(list.map((x) => x.address)); else if (err.code === 'ENOTFOUND' || err.code === 'ENODATA') resolve([]); else reject(new Error(err.code)); });
	});
}
async function blocklistRows(ip) {
	if (ip.includes(':')) return [row('Чёрные списки', 'для IPv6 не проверяются')];
	return Promise.all(BLOCKLISTS.map(async ([n, zone]) => {
		try {
			const state = listing(await systemResolve(reverseNibbles(ip) + '.' + zone));
			return state === 'listed' ? row(n, 'адрес в списке', 'https://check.spamhaus.org/results?query=' + enc(ip), 'bad') : state === 'clean' ? row(n, 'не значится', '', 'ok') : row(n, 'список не отвечает вашему DNS-серверу');
		} catch (e) { return row(n, 'неизвестно: ' + e.message); }
	}));
}
async function torRows(ip) {
	if (ip.includes(':')) return [row('Tor', 'для IPv6 не проверяется')];
	const hit = (await dns(reverseNibbles(ip) + '.dnsel.torproject.org', 'A')).includes('127.0.0.2');
	return [row('Tor', hit ? 'это выходной узел Tor' : 'среди выходных узлов Tor не значится', '', hit ? 'warn' : 'ok')];
}

// ---------------------------------------------------------------- email
const hashOf = (algo, s) => node('crypto').createHash(algo).update(s).digest('hex');
async function emailDomainRows(email) {
	const domain = email.split('@')[1];
	const [mx, own, dmarc] = await Promise.all([dns(domain, 'MX'), txt(domain), txt('_dmarc.' + domain)]);
	const hosts = mx.map((m) => m.split(' ').pop()).filter((h) => h !== '.');
	return [row('Приём почты', hosts.length ? 'домен принимает письма' : 'почтовых серверов нет: письма сюда не дойдут', '', hosts.length ? 'ok' : 'bad'), ...hosts.slice(0, 8).map((h) => row('MX', h)), disposableRow(domain), ...mailVerdict(own, dmarc)];
}
// the service answers with the names of leaks only: no passwords, nothing from inside them
async function breachRows(email) {
	const r = await get('https://api.xposedornot.com/v1/check-email/' + enc(email));
	if (r.status === 404 || (r.json && r.json.Error)) return [row('Утечки', 'в базе XposedOrNot адрес не найден', '', 'ok')];
	const names = ((expect(r).breaches || [])[0] || []).map(String);
	return [row('Утечки', names.length ? 'адрес встречается в известных утечках: ' + names.length + '. Смените пароли там и включите вход в два шага' : 'не найден', '', names.length ? 'bad' : 'ok'), ...names.map((n) => row('Сервис', n))];
}
async function gravatarRows(email) {
	const hash = hashOf('sha256', email.trim().toLowerCase());
	const r = await get('https://api.gravatar.com/v3/profiles/' + hash);
	if (r.status === 404) return [];
	const j = expect(r), rows = [];
	const add = (k, v) => { if (v) rows.push(row(k, v)); };
	rows.push(dress(row('Профиль', j.display_name || 'есть', j.profile_url), { avatar: j.avatar_url || '', title: j.display_name || 'Gravatar' }));
	add('Описание', j.description); add('Место', j.location); add('Компания', j.company); add('Должность', j.job_title);
	for (const a of j.verified_accounts || []) rows.push(row(a.service_label || 'Аккаунт', a.url, a.url));
	return rows;
}
async function githubByEmailRows(email) {
	const j = expect(await get('https://api.github.com/search/users?q=' + enc(email + ' in:email')));
	// the search is by words, so a long list means the words matched, not the address
	return j.total_count > 5 ? [row('GitHub', 'поиск вернул слишком много совпадений (' + j.total_count + '), это не про один адрес')] : (j.items || []).map((u) => row('Возможное совпадение', u.login, u.html_url));
}

// ---------------------------------------------------------------- phone: what the number itself says; nothing is sent anywhere
const DIAL = { 1: 'США или Канада', 7: 'Россия или Казахстан', 20: 'Египет', 30: 'Греция', 31: 'Нидерланды', 32: 'Бельгия', 33: 'Франция', 34: 'Испания', 39: 'Италия', 41: 'Швейцария', 43: 'Австрия', 44: 'Великобритания', 45: 'Дания', 46: 'Швеция', 47: 'Норвегия', 48: 'Польша', 49: 'Германия', 52: 'Мексика', 54: 'Аргентина', 55: 'Бразилия', 60: 'Малайзия', 61: 'Австралия', 62: 'Индонезия', 63: 'Филиппины', 64: 'Новая Зеландия', 65: 'Сингапур', 66: 'Таиланд', 81: 'Япония', 82: 'Южная Корея', 84: 'Вьетнам', 86: 'Китай', 90: 'Турция', 91: 'Индия', 92: 'Пакистан', 98: 'Иран', 351: 'Португалия', 353: 'Ирландия', 358: 'Финляндия', 359: 'Болгария', 370: 'Литва', 371: 'Латвия', 372: 'Эстония', 373: 'Молдова', 374: 'Армения', 375: 'Беларусь', 380: 'Украина', 381: 'Сербия', 420: 'Чехия', 421: 'Словакия', 852: 'Гонконг', 966: 'Саудовская Аравия', 971: 'ОАЭ', 972: 'Израиль', 992: 'Таджикистан', 993: 'Туркменистан', 994: 'Азербайджан', 995: 'Грузия', 996: 'Киргизия', 998: 'Узбекистан' };
// only countries that keep a single time zone: for the rest the number does not say which one
const ONE_ZONE = { 20: 'Africa/Cairo', 30: 'Europe/Athens', 31: 'Europe/Amsterdam', 32: 'Europe/Brussels', 33: 'Europe/Paris', 39: 'Europe/Rome', 41: 'Europe/Zurich', 43: 'Europe/Vienna', 44: 'Europe/London', 45: 'Europe/Copenhagen', 46: 'Europe/Stockholm', 47: 'Europe/Oslo', 48: 'Europe/Warsaw', 49: 'Europe/Berlin', 65: 'Asia/Singapore', 66: 'Asia/Bangkok', 81: 'Asia/Tokyo', 82: 'Asia/Seoul', 84: 'Asia/Ho_Chi_Minh', 86: 'Asia/Shanghai', 90: 'Europe/Istanbul', 91: 'Asia/Kolkata', 98: 'Asia/Tehran', 353: 'Europe/Dublin', 358: 'Europe/Helsinki', 359: 'Europe/Sofia', 370: 'Europe/Vilnius', 371: 'Europe/Riga', 372: 'Europe/Tallinn', 374: 'Asia/Yerevan', 375: 'Europe/Minsk', 380: 'Europe/Kyiv', 420: 'Europe/Prague', 852: 'Asia/Hong_Kong', 971: 'Asia/Dubai', 972: 'Asia/Jerusalem', 994: 'Asia/Baku', 995: 'Asia/Tbilisi', 996: 'Asia/Bishkek', 998: 'Asia/Tashkent' };
function phoneRows(number, now) {
	const d = number.replace(/\D/g, '');
	const prefix = [3, 2, 1].map((n) => d.slice(0, n)).find((p) => DIAL[p]);
	let country = prefix ? DIAL[prefix] : 'код страны не распознан', kind = '';
	if (prefix === '7') {
		country = /^7[67]/.test(d) ? 'Казахстан' : 'Россия';
		kind = /^79/.test(d) ? 'мобильный' : /^7800/.test(d) ? 'бесплатный 8-800' : /^7[348]/.test(d) ? 'городской' : '';
	}
	const rows = [row('Номер', '+' + d), row('Страна по коду', country)];
	if (kind) rows.push(row('Тип по коду', kind));
	if (ONE_ZONE[prefix]) rows.push(row('Время там сейчас', new Intl.DateTimeFormat('ru-RU', { timeZone: ONE_ZONE[prefix], hour: '2-digit', minute: '2-digit', weekday: 'short' }).format(now || new Date())));
	else if (prefix === '7' || prefix === '1') rows.push(row('Время там сейчас', 'в стране несколько часовых поясов, по номеру не определить'));
	rows.push(row('Оператор', 'по номеру надёжно не определяется: номера переносят между операторами'));
	return rows;
}
const phoneLinkRows = (number) => {
	const d = number.replace(/\D/g, '');
	return [row('Отзывы о номере', 'neberitrubku.ru', 'https://www.neberitrubku.ru/nomer/' + d), row('WhatsApp', 'открыть чат (есть ли там аккаунт, заранее неизвестно)', 'https://wa.me/' + d), row('Поиск', 'номер в кавычках', 'https://yandex.ru/search/?text=' + enc('"+' + d + '"'))];
};

// ---------------------------------------------------------------- user names: services that say plainly "yes" or "no"
const byStatus = (r) => (r.status === 200 ? true : r.status === 404 ? false : null);
const byList = (r) => (r.status === 200 && Array.isArray(r.json) ? r.json.length > 0 : null);
const SITES = [
	{ n: 'GitHub', api: (u) => 'https://api.github.com/users/' + enc(u), page: (u) => 'https://github.com/' + enc(u), has: byStatus },
	{ n: 'GitLab', api: (u) => 'https://gitlab.com/api/v4/users?username=' + enc(u), page: (u) => 'https://gitlab.com/' + enc(u), has: byList },
	{ n: 'Codeberg', api: (u) => 'https://codeberg.org/api/v1/users/' + enc(u), page: (u) => 'https://codeberg.org/' + enc(u), has: byStatus },
	{ n: 'Docker Hub', api: (u) => 'https://hub.docker.com/v2/users/' + enc(u.toLowerCase()) + '/', page: (u) => 'https://hub.docker.com/u/' + enc(u), has: byStatus },
	{ n: 'DEV', api: (u) => 'https://dev.to/api/users/by_username?url=' + enc(u), page: (u) => 'https://dev.to/' + enc(u), has: byStatus },
	{ n: 'Hacker News', api: (u) => 'https://hacker-news.firebaseio.com/v0/user/' + enc(u) + '.json', page: (u) => 'https://news.ycombinator.com/user?id=' + enc(u), has: (r) => (r.status === 200 ? r.json !== null : null) },
	{ n: 'Codeforces', api: (u) => 'https://codeforces.com/api/user.info?handles=' + enc(u), page: (u) => 'https://codeforces.com/profile/' + enc(u), has: (r) => (r.json && r.json.status === 'OK' ? true : r.json && /not found/i.test(r.json.comment || '') ? false : null) },
	{ n: 'Lichess', api: (u) => 'https://lichess.org/api/user/' + enc(u), page: (u) => 'https://lichess.org/@/' + enc(u), has: byStatus },
	{ n: 'Chess.com', api: (u) => 'https://api.chess.com/pub/player/' + enc(u.toLowerCase()), page: (u) => 'https://www.chess.com/member/' + enc(u), has: byStatus },
	{ n: 'Keybase', api: (u) => 'https://keybase.io/_/api/1.0/user/lookup.json?usernames=' + enc(u) + '&fields=basics', page: (u) => 'https://keybase.io/' + enc(u), has: (r) => (r.json && r.json.status && r.json.status.code === 0 ? !!(r.json.them && r.json.them[0]) : null) },
	{ n: 'Steam', api: (u) => 'https://steamcommunity.com/id/' + enc(u) + '?xml=1', page: (u) => 'https://steamcommunity.com/id/' + enc(u), has: (r) => (r.status !== 200 ? null : /<steamID64>\d+/.test(r.text) ? true : /could not be found/i.test(r.text) ? false : null) },
	{ n: 'Bluesky', api: (u) => 'https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=' + enc(u.includes('.') ? u : u + '.bsky.social'), page: (u) => 'https://bsky.app/profile/' + enc(u.includes('.') ? u : u + '.bsky.social'), has: (r) => (r.status === 200 ? true : r.status === 400 && r.json && /not found/i.test(r.json.message || '') ? false : null) },
	// a Telegram name with a public page shows its title and name; an unused one shows only an offer to write to it
	{ n: 'Telegram', api: (u) => 'https://t.me/' + enc(u), page: (u) => 'https://t.me/' + enc(u), has: (r) => (r.status === 200 && /class="tgme_page_title"/.test(r.text) ? true : null) },
	{ n: 'Reddit', api: (u) => 'https://www.reddit.com/user/' + enc(u) + '/about.json', page: (u) => 'https://www.reddit.com/user/' + enc(u), has: (r) => (r.status === 404 ? false : r.status === 200 && r.json && r.json.data ? true : null) },
	// each of these told a real account from a made-up one when it was added
	...[
		['RubyGems', 'https://rubygems.org/api/v1/profiles/{}.json', 'https://rubygems.org/profiles/{}'], ['crates.io', 'https://crates.io/api/v1/users/{}', 'https://crates.io/users/{}'], ['Hugging Face', 'https://huggingface.co/api/users/{}/overview', 'https://huggingface.co/{}'],
		['SourceForge', 'https://sourceforge.net/rest/u/{}/profile', 'https://sourceforge.net/u/{}/profile/'], ['Bitbucket', 'https://api.bitbucket.org/2.0/workspaces/{}', 'https://bitbucket.org/{}/'], ['Gitea', 'https://gitea.com/api/v1/users/{}', 'https://gitea.com/{}'],
		['WordPress.org', 'https://profiles.wordpress.org/{}/'], ['Codewars', 'https://www.codewars.com/api/v1/users/{}', 'https://www.codewars.com/users/{}'], ['Exercism', 'https://exercism.org/profiles/{}'], ['HackerRank', 'https://www.hackerrank.com/rest/contests/master/hackers/{}/profile', 'https://www.hackerrank.com/profile/{}'], ['AtCoder', 'https://atcoder.jp/users/{}'], ['HackerOne', 'https://hackerone.com/{}'],
		['Habr', 'https://habr.com/ru/users/{}/'], ['Pikabu', 'https://pikabu.ru/@{}'], ['OK.ru', 'https://ok.ru/{}'], ['Boosty', 'https://api.boosty.to/v1/blog/{}', 'https://boosty.to/{}'], ['Mastodon.social', 'https://mastodon.social/api/v1/accounts/lookup?acct={}', 'https://mastodon.social/@{}'], ['Matrix.org', 'https://matrix.org/_matrix/client/v3/profile/%40{}%3Amatrix.org', 'https://matrix.to/#/@{}:matrix.org'],
		['Bandcamp', 'https://bandcamp.com/{}'], ['Mixcloud', 'https://api.mixcloud.com/{}/', 'https://www.mixcloud.com/{}/'], ['Vimeo', 'https://vimeo.com/{}'], ['Dailymotion', 'https://api.dailymotion.com/user/{}', 'https://www.dailymotion.com/{}'], ['Flickr', 'https://www.flickr.com/people/{}/'], ['Dribbble', 'https://dribbble.com/{}'], ['Disqus', 'https://disqus.com/by/{}/'],
		['Minecraft', 'https://api.mojang.com/users/profiles/minecraft/{}', 'https://namemc.com/profile/{}'], ['osu!', 'https://osu.ppy.sh/users/{}'], ['Speedrun.com', 'https://www.speedrun.com/api/v1/users/{}', 'https://www.speedrun.com/users/{}'],
	].map(([n, api, page]) => ({ n, api: (u) => api.replace('{}', enc(u)), page: (u) => (page || api).replace('{}', enc(u)), has: byStatus })),
	// the name is part of the address of these: a name with a dot or an underscore cannot exist there
	...[['LiveJournal', 'https://{}.livejournal.com/'], ['Substack', 'https://{}.substack.com/feed', 'https://{}.substack.com/'], ['itch.io', 'https://{}.itch.io/'], ['Gumroad', 'https://{}.gumroad.com/']]
		.map(([n, api, page]) => ({ n, host: true, api: (u) => api.replace('{}', u.toLowerCase()), page: (u) => (page || api).replace('{}', u.toLowerCase()), has: byStatus })),
	{ n: 'Duolingo', api: (u) => 'https://www.duolingo.com/2017-06-30/users?username=' + enc(u), page: (u) => 'https://www.duolingo.com/profile/' + enc(u), has: (r) => (r.status === 200 && r.json && Array.isArray(r.json.users) ? r.json.users.length > 0 : null) },
	{ n: 'LeetCode', api: (u) => 'https://leetcode.com/graphql?query=' + enc('{matchedUser(username:' + JSON.stringify(u) + '){username}}'), page: (u) => 'https://leetcode.com/u/' + enc(u) + '/', has: (r) => (r.status === 200 && r.json && r.json.data ? !!r.json.data.matchedUser : null) },
	...['en', 'ru'].map((lang) => ({ n: lang === 'en' ? 'Wikipedia' : 'Википедия', api: (u) => 'https://' + lang + '.wikipedia.org/w/api.php?action=query&list=users&format=json&ususers=' + enc(u), page: (u) => 'https://' + lang + '.wikipedia.org/wiki/User:' + enc(u), has: (r) => { const x = r.status === 200 && r.json && r.json.query && r.json.query.users && r.json.query.users[0]; return x ? !('missing' in x) && !('invalid' in x) : null; } })),
];
// sites that do not tell a script whether an account exists: only a link to look with one's own eyes
const BY_HAND = [['Instagram', 'https://www.instagram.com/{}/'], ['X (Twitter)', 'https://x.com/{}'], ['TikTok', 'https://www.tiktok.com/@{}'], ['VK', 'https://vk.com/{}'], ['YouTube', 'https://www.youtube.com/@{}'], ['Facebook', 'https://www.facebook.com/{}'], ['Twitch', 'https://www.twitch.tv/{}'], ['Pinterest', 'https://www.pinterest.com/{}/'], ['Tumblr', 'https://{}.tumblr.com/'], ['Medium', 'https://medium.com/@{}'], ['SoundCloud', 'https://soundcloud.com/{}'], ['Last.fm', 'https://www.last.fm/user/{}'], ['Patreon', 'https://www.patreon.com/{}'], ['Linktree', 'https://linktr.ee/{}'], ['Kaggle', 'https://www.kaggle.com/{}'], ['Behance', 'https://www.behance.net/{}'], ['DeviantArt', 'https://www.deviantart.com/{}'], ['PyPI', 'https://pypi.org/user/{}/'], ['npm', 'https://www.npmjs.com/~{}'], ['Replit', 'https://replit.com/@{}'], ['Roblox (поиск)', 'https://www.roblox.com/search/users?keyword={}'], ['Fragment (имя @)', 'https://fragment.com/username/{}']];
const byHandRows = (u) => BY_HAND.map(([n, page]) => row(n, 'открыть и посмотреть', page.replace('{}', enc(u))));
async function checkSite(site, user) {
	if (site.host && !/^[a-z0-9][a-z0-9-]{0,61}$/i.test(user)) return { site: site.n, state: 'no', note: '', url: site.page(user) };

	try {
		const r = await get(site.api(user)), has = site.has(r);
		return { site: site.n, state: has === true ? 'yes' : has === false ? 'no' : 'unknown', note: has === null ? 'ответ ' + r.status : '', url: site.page(user) };
	} catch (e) { return { site: site.n, state: 'unknown', note: e.message, url: site.page(user) }; }
}
const accountRows = async (user) => (await pool(SITES, 8, (s) => checkSite(s, user))).map((r) => row(r.site, STATE[r.state] + (r.note ? ' (' + r.note + ')' : ''), r.url));

async function githubProfileRows(user) {
	const r = await get('https://api.github.com/users/' + enc(user));
	if (r.status === 404) return [];
	const j = expect(r), rows = [];
	const add = (k, v, l) => { if (v || v === 0) rows.push(row(k, v, l)); };
	rows.push(dress(row('Аккаунт', j.login || user, 'https://github.com/' + enc(j.login || user)), { avatar: j.avatar_url || '', title: j.name || j.login || user, about: j.bio || '' }));
	add('Имя', j.name); add('Тип', j.type === 'Organization' ? 'организация' : 'пользователь'); add('О себе', j.bio); add('Компания', j.company); add('Место', j.location);
	add('Сайт', j.blog, /^https:\/\//.test(j.blog || '') ? j.blog : ''); add('Репозиториев', j.public_repos); add('Подписчиков', j.followers); add('Создан', String(j.created_at || '').slice(0, 10));
	return rows;
}
async function keybaseRows(user) {
	const j = expect(await get('https://keybase.io/_/api/1.0/user/lookup.json?usernames=' + enc(user) + '&fields=basics,proofs_summary'));
	const them = j.them && j.them[0];
	if (!them) return [];
	return ((them.proofs_summary && them.proofs_summary.all) || []).map((p) => row(p.proof_type, p.nametag, p.service_url));
}
// the public keys GitHub shows for an account, as the fingerprints that identify them
function keyRows(text) {
	return text.split('\n').map((l) => l.trim().split(/\s+/)).filter((p) => p.length >= 2 && /^(ssh|ecdsa|sk)-/.test(p[0])).map((p) => row(p[0], 'SHA256:' + node('crypto').createHash('sha256').update(Buffer.from(p[1], 'base64')).digest('base64').replace(/=+$/, '')));
}
async function sshKeyRows(user) {
	const r = await get('https://github.com/' + enc(user) + '.keys', { Accept: 'text/plain' });
	if (r.status === 404) return [];
	if (r.status !== 200) throw badAnswer(r.status);
	return keyRows(r.text);
}

// ---------------------------------------------------------------- wallets
const EXPLORER = { TON: 'https://tonviewer.com/', Bitcoin: 'https://blockstream.info/address/', 'Ethereum и совместимые сети': 'https://etherscan.io/address/', Tron: 'https://tronscan.org/#/address/', Litecoin: 'https://litecoinspace.org/address/', Solana: 'https://solscan.io/account/' };
const walletRows = (a) => { const coin = coinOf(a); return [row('Сеть по виду адреса', coin), row('Обозреватель блоков', 'открыть адрес', EXPLORER[coin] + enc(a))]; };

// ---------------------------------------------------------------- blockchains: public ledgers, read only
// What a ledger shows is who sent what to which address and when. Who stands behind an address it does not say:
// a name here is only what the explorer itself has labelled.
const clip = (s, n) => { const t = String(s == null ? '' : s).replace(/\s+/g, ' ').trim(); return t.length > n ? t.slice(0, n) + '…' : t; };
const day = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 16).replace('T', ' ');
// whole units from a string of the smallest ones, without losing digits of big numbers
function units(raw, decimals, places = 6) {
	let n; try { n = BigInt(String(raw).split('.')[0]); } catch (e) { return '0'; }
	const sign = n < 0n ? '-' : ''; if (n < 0n) n = -n;
	const base = 10n ** BigInt(decimals), whole = (n / base).toString(), part = (n % base).toString().padStart(decimals, '0').slice(0, places).replace(/0+$/, '');
	return sign + whole + (part ? '.' + part : '');
}

// who the wallet dealt with: moves are [{peer, name, in, amount (BigInt, smallest units), scam}]
function tally(moves) {
	const by = new Map();
	for (const m of moves) {
		if (!m.peer) continue;
		let p = by.get(m.peer);
		if (!p) by.set(m.peer, (p = { peer: m.peer, name: '', inN: 0, outN: 0, inSum: 0n, outSum: 0n, scam: false }));
		if (m.name) p.name = m.name;
		if (m.icon) p.icon = m.icon;
		if (m.scam) p.scam = true;
		if (m.in) { p.inN++; p.inSum += m.amount; } else { p.outN++; p.outSum += m.amount; }
	}
	return [...by.values()].sort((a, b) => b.inN + b.outN - (a.inN + a.outN) || (b.inSum + b.outSum > a.inSum + a.outSum ? 1 : -1));
}
function peerRows(moves, decimals, symbol, link) {
	return tally(moves).slice(0, 40).map((p) => {
		const parts = [];
		if (p.inN) parts.push('получено от него: ' + p.inN + ' раз, ' + units(p.inSum, decimals) + ' ' + symbol);
		if (p.outN) parts.push('отправлено ему: ' + p.outN + ' раз, ' + units(p.outSum, decimals) + ' ' + symbol);
		const r = row(p.peer, (p.name ? p.name + ' · ' : '') + parts.join('; ') + (p.scam ? ' · помечен обозревателем как мошеннический' : ''), link(p.peer), p.scam ? 'bad' : undefined);
		r.peer = { address: p.peer, name: p.name, scam: p.scam, text: parts.join('; '), icon: p.icon, inN: p.inN, outN: p.outN, inAmount: p.inSum ? units(p.inSum, decimals) + ' ' + symbol : '', outAmount: p.outSum ? units(p.outSum, decimals) + ' ' + symbol : '' };
		return r;
	});
}

// ---------------------------------------------------------------- TON
function crc16(bytes) {
	let crc = 0;
	for (const b of bytes) { crc ^= b << 8; for (let i = 0; i < 8; i++) crc = (crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1) & 0xffff; }
	return crc;
}
// "0:ab12…" as wallets show it (UQ…, the non-bounceable form)
function tonFriendly(raw) {
	const m = /^(-?[01]):([0-9a-fA-F]{64})$/.exec(String(raw || ''));
	if (!m) return String(raw || '');
	const b = new Uint8Array(36);
	b[0] = 0x51; b[1] = m[1] === '-1' ? 0xff : Number(m[1]);
	for (let i = 0; i < 32; i++) b[2 + i] = parseInt(m[2].substr(i * 2, 2), 16);
	const crc = crc16(b.subarray(0, 34));
	b[34] = crc >> 8; b[35] = crc & 255;
	return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_');
}
const tonLink = (a) => 'https://tonviewer.com/' + enc(a);

// without a key TonAPI allows about one request a second: they go one after another
let tonLine = Promise.resolve(), tonLast = 0;
const sleepFor = (ms) => new Promise((r) => setTimeout(r, ms));
function tonGet(path) {
	const job = tonLine.then(async () => {
		for (let attempt = 0; ; attempt++) {
			const gap = (KEYS.tonapi ? 150 : 1150) - (Date.now() - tonLast);
			if (gap > 0) await sleepFor(gap);
			const r = await get('https://tonapi.io/v2/' + path);
			tonLast = Date.now();
			if (r.status !== 429 || attempt >= 3) return r;
			await sleepFor(1500 * (attempt + 1));
		}
	});
	tonLine = job.catch(() => {});
	return job;
}
// the address behind what was typed (a .ton name is looked up), once per search
function tonAddress(ctx, v) {
	if (!/\.ton$/i.test(v)) return Promise.resolve(v);
	if (!ctx.ton) {
		ctx.ton = tonGet('dns/' + enc(v.toLowerCase()) + '/resolve').then((r) => {
			const a = r.json && r.json.wallet && r.json.wallet.address;
			if (!a) throw new Error(r.status === 404 ? 'такого .ton-имени нет' : 'имя не ведёт к кошельку');
			return typeof a === 'string' ? a : a.address;
		});
		ctx.ton.catch(() => { ctx.ton = null; });
	}
	return ctx.ton;
}
const tonOk = (r) => { if (r.status === 404) throw new Error('такого адреса TonAPI не знает'); return expect(r); };

async function tonAccountRows(ctx, v) {
	const a = await tonAddress(ctx, v), j = tonOk(await tonGet('accounts/' + enc(a))), rows = [];
	const add = (k, val, l, level) => { if (val) rows.push(row(k, val, l, level)); };
	if (j.is_scam) add('Внимание', 'TonAPI помечает этот адрес как мошеннический', '', 'bad');
	add('Адрес', tonFriendly(j.address), tonLink(j.address));
	add('Служебная запись', j.address);
	add('Метка обозревателя', j.name);
	add('Остаток', units(j.balance, 9) + ' TON');
	add('Состояние', j.status);
	add('Тип', (j.interfaces || []).join(', ') || (j.is_wallet ? 'кошелёк' : ''));
	add('Последняя активность', j.last_activity && day(j.last_activity));
	const names = await tonGet('accounts/' + enc(a) + '/dns/backresolve');
	for (const d of (names.json && names.json.domains) || []) add('Имя в сети', d);
	return rows;
}
async function tonTokenRows(ctx, v) {
	const j = tonOk(await tonGet('accounts/' + enc(await tonAddress(ctx, v)) + '/jettons'));
	return (j.balances || []).filter((b) => b.balance !== '0').slice(0, 100).map((b) => {
		const t = b.jetton || {}, doubt = t.verification === 'blacklist';
		const amount = units(b.balance, t.decimals === undefined ? 9 : t.decimals), marks = doubt ? ' · в чёрном списке' : t.verification === 'whitelist' ? ' · проверенный' : '';
		return dress(row(clip(t.symbol || t.name || '?', 24), amount + ' · ' + clip(t.name, 60) + marks, tonLink(t.address), doubt ? 'bad' : undefined), { img: t.image, title: clip(t.symbol || t.name || '?', 24), sub: clip(t.name, 60) + marks, amount });
	});
}

// Telegram keeps three kinds of things on TON: collectible gifts, user names and anonymous numbers
const traits = (meta) => ((meta && meta.attributes) || []).map((x) => x.trait_type + ': ' + x.value).join(' · ');
const giftSlug = (name) => { const m = /^(.+?)\s*#(\d+)$/.exec(String(name || '')); return m ? m[1].replace(/[^A-Za-z0-9]/g, '') + '-' + m[2] : ''; };
function nftKind(item) {
	const meta = item.metadata || {}, col = (item.collection && item.collection.name) || '';
	if (/nft\.fragment\.com\/gift\//i.test(String(meta.image || '') + String(meta.lottie || '')) && giftSlug(meta.name)) return 'gift';
	if (/telegram usernames/i.test(col)) return 'username';
	if (/anonymous telegram numbers/i.test(col)) return 'number';
	return 'other';
}
function nftRows(items) {
	const order = { gift: 0, username: 1, number: 2, other: 3 };
	const label = { gift: 'Подарок Telegram', username: 'Имя Telegram', number: 'Анонимный номер', other: 'NFT' };
	return items.map((it) => ({ it, kind: nftKind(it) })).sort((a, b) => order[a.kind] - order[b.kind]).map(({ it, kind }) => {
		const meta = it.metadata || {}, name = clip(meta.name || it.dns || 'без названия', 80), col = (it.collection && it.collection.name) || '';
		const doubt = it.trust === 'blacklist';
		const text = name + (kind === 'gift' ? ' · ' + traits(meta) : kind === 'other' && col ? ' · коллекция ' + clip(col, 50) : '') + (it.sale ? ' · выставлен на продажу' : '') + (doubt ? ' · в чёрном списке (часто это рекламная рассылка)' : '');
		const preview = (it.previews || []).find((p) => p.resolution === '500x500') || (it.previews || [])[1];
		const handle = kind === 'username' ? '@' + String(meta.name || it.dns || '').replace(/^@/, '').replace(/\.t\.me$/i, '') : '';
		return dress(row(label[kind], text, kind === 'gift' ? 'https://t.me/nft/' + giftSlug(meta.name) : tonLink(it.address), doubt ? 'warn' : undefined),
			{ kind, img: (preview && preview.url) || meta.image, title: name, sub: kind === 'other' ? clip(col, 40) : label[kind], traits: kind === 'gift' ? (meta.attributes || []).map((x) => [String(x.trait_type), String(x.value)]) : [], target: kind === 'gift' ? 't.me/nft/' + giftSlug(meta.name) : /^@[A-Za-z][A-Za-z0-9_]{3,31}$/.test(handle) ? handle : '' });
	});
}
async function tonNftRows(ctx, v) {
	const a = enc(await tonAddress(ctx, v)), all = [];
	for (let offset = 0; offset < 600; offset += 200) {
		const j = tonOk(await tonGet('accounts/' + a + '/nfts?limit=200&offset=' + offset + '&indirect_ownership=true'));
		all.push(...(j.nft_items || []));
		if ((j.nft_items || []).length < 200) break;
	}
	const rows = nftRows(all), gifts = all.filter((i) => nftKind(i) === 'gift').length;
	if (all.length) rows.unshift(row('Всего', all.length + (all.length >= 600 ? '+' : '') + ', из них подарков Telegram: ' + gifts));
	return rows;
}

// the last operations, fetched once for both cards
function tonEvents(ctx, v) {
	if (!ctx.events) {
		ctx.events = (async () => { const a = await tonAddress(ctx, v); const me = tonOk(await tonGet('accounts/' + enc(a))).address; return { me, events: tonOk(await tonGet('accounts/' + enc(a) + '/events?limit=100')).events || [] }; })();
		ctx.events.catch(() => { ctx.events = null; });
	}
	return ctx.events;
}
function tonMoves(me, events) {
	const moves = [];
	for (const e of events) for (const act of e.actions || []) {
		const body = act[act.type] || {}, from = body.sender, to = body.recipient;
		if (!from || !to || act.status === 'failed') continue;
		const incoming = to.address === me, other = incoming ? from : to;
		if (other.address === me) continue;
		moves.push({ time: e.timestamp, type: act.type, in: incoming, peer: tonFriendly(other.address), name: other.name || '', icon: other.icon || '', scam: !!(other.is_scam || e.is_scam), amount: act.type === 'TonTransfer' ? BigInt(body.amount || 0) : 0n, jetton: act.type === 'JettonTransfer' && body.jetton ? units(body.amount || 0, body.jetton.decimals === undefined ? 9 : body.jetton.decimals) + ' ' + clip(body.jetton.symbol, 16) : '', item: act.type === 'NftItemTransfer' ? tonFriendly(body.nft) : '', comment: body.comment || '' });
	}
	return moves;
}
async function tonHistoryRows(ctx, v) {
	const { me, events } = await tonEvents(ctx, v);
	return tonMoves(me, events).slice(0, 80).map((m) => {
		const what = m.type === 'TonTransfer' ? units(m.amount, 9) + ' TON' : m.jetton || (m.item ? 'NFT ' + short(m.item) : m.type);
		const r = row(day(m.time), (m.in ? '← получено ' : '→ отправлено ') + what + (m.in ? ' от ' : ' на ') + (m.name || m.peer) + (m.comment ? ' · «' + clip(m.comment, 90) + '»' : ''), tonLink(m.peer), m.scam ? 'warn' : undefined);
		r.seek = m.peer;
		return dress(r, { in: m.in, amount: what, who: m.name || m.peer, comment: clip(m.comment, 140) });
	});
}
async function tonPeerRows(ctx, v) {
	const { me, events } = await tonEvents(ctx, v);
	return peerRows(tonMoves(me, events), 9, 'TON', tonLink);
}

// ---------------------------------------------------------------- Telegram gifts by their public page
const plain = (html) => String(html).replace(/<mark>/g, ' (').replace(/<\/mark>/g, ')').replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&nbsp;| /g, ' ').replace(/\s+/g, ' ').trim();
const GIFT_FIELDS = { Owner: 'Владелец', Model: 'Модель', Backdrop: 'Фон', Symbol: 'Символ', Quantity: 'Выпущено', 'Original Details': 'Как подарен', Value: 'Оценка', Availability: 'Наличие', 'Gifted by': 'Подарил', 'Hosted on': 'Хранится' };
function giftPage(html, slug) {
	const title = (/<meta property="og:title" content="([^"]*)"/.exec(html) || [])[1];
	const rows = [];
	for (const m of html.matchAll(/<tr>\s*<th>([\s\S]*?)<\/th>\s*<td[^>]*>([\s\S]*?)<\/td>/g)) {
		const key = plain(m[1]), text = plain(m[2]);
		if (!text) continue;
		const href = (/href="(https:\/\/(?:t\.me|tonviewer\.com|tonscan\.org)\/[^"\s<>]+)"/.exec(m[2]) || [])[1];
		const r = row(GIFT_FIELDS[key] || key, text, href);
		const address = (/(?:tonviewer\.com|tonscan\.org\/address)\/([EU]Q[A-Za-z0-9_-]{46})/.exec(m[2]) || [])[1];
		if (address) r.seek = address;
		rows.push(r);
	}
	return rows.length ? [dress(row('Подарок', plain(title || slug), 'https://t.me/nft/' + slug), { hero: 'https://nft.fragment.com/gift/' + enc(slug.toLowerCase()) + '.webp' }), ...rows] : [];
}
// the page is fetched once for both cards
function giftRows(ctx, slug) {
	if (!ctx.gift) {
		ctx.gift = get('https://t.me/nft/' + enc(slug), { Accept: 'text/html' }).then((r) => { if (r.status !== 200) throw badAnswer(r.status); return giftPage(r.text, slug); });
		ctx.gift.catch(() => { ctx.gift = null; });
	}
	return ctx.gift;
}

// What the page itself says about the owner: a linked account, a Telegram name kept on TON, a wallet, or only a shown name
function ownerOf(rows) {
	const r = rows.find((x) => x[0] === 'Владелец');
	if (!r) return null;
	const text = r[1].trim(), linked = /^https:\/\/t\.me\/([A-Za-z][A-Za-z0-9_]{3,31})\/?$/.exec(r[2] || ''), named = /^([a-z][a-z0-9_]{3,31})\.t\.me$/i.exec(text);
	if (linked) return { kind: 'account', user: linked[1], shown: text };
	if (named) return { kind: 'tonname', user: named[1], shown: text };
	if (coinOf(text) === 'TON') return { kind: 'wallet', address: text, shown: text };
	if (r.seek && coinOf(r.seek) === 'TON') return { kind: 'wallet', address: r.seek, shown: text };
	return { kind: 'shown', shown: text };
}
// the public page of a Telegram name: what anyone sees by opening t.me/name
function telegramPage(html) {
	if (!/class="tgme_page_title"/.test(html)) return null;
	const meta = (n) => plain((new RegExp('<meta property="og:' + n + '" content="([^"]*)"').exec(html) || [])[1] || '');
	return { name: meta('title'), about: meta('description'), image: meta('image') };
}
function accountRow(user, how) {
	const r = row('Аккаунт Telegram', '@' + user + (how ? ' · ' + how : ''), 'https://t.me/' + enc(user));
	r.seek = '@' + user;
	return r;
}
async function profileRows(user) {
	const r = await get('https://t.me/' + enc(user), { Accept: 'text/html' }).catch(() => null);
	const page = r && r.status === 200 ? telegramPage(r.text) : null;
	if (!page) return [row('Открытый профиль', 'страница t.me/' + user + ' ничего не показывает')];
	const about = page.about && !/^You can (contact|view)/i.test(page.about) ? clip(page.about, 300) : '';
	const rows = [dress(row('Имя в профиле', page.name || '—'), { avatar: page.image || '', title: page.name || '@' + user, about })];
	if (about) rows.push(row('О себе', about));
	return rows;
}
// Telegram names that lie on a wallet as its property, found among its NFTs
function walletNames(items) {
	return items.filter((i) => nftKind(i) === 'username').map((i) => String((i.metadata && i.metadata.name) || i.dns || '').replace(/^@/, '').replace(/\.t\.me$/i, '')).filter((n) => /^[A-Za-z][A-Za-z0-9_]{3,31}$/.test(n));
}
async function walletAccountRows(address) {
	const j = tonOk(await tonGet('accounts/' + enc(address))), friendly = tonFriendly(j.address);
	const wallet = row('Кошелёк владельца', (j.name ? j.name + ' · ' : '') + friendly, tonLink(friendly));
	wallet.seek = friendly;
	const rows = [wallet], seen = new Set();
	const add = (user, how) => { if (!seen.has(user.toLowerCase())) { seen.add(user.toLowerCase()); rows.push(accountRow(user, how)); } };
	const label = /^([a-z][a-z0-9_]{3,31})\.t\.me$/i.exec(j.name || '');
	if (label) add(label[1], 'кошелёк подписан этим именем');
	const [back, nfts] = [await tonGet('accounts/' + enc(address) + '/dns/backresolve'), await tonGet('accounts/' + enc(address) + '/nfts?limit=200&indirect_ownership=true')];
	const items = (nfts.json && nfts.json.nft_items) || [];
	for (const name of walletNames(items).slice(0, 30)) add(name, 'имя лежит на этом кошельке');
	for (const d of ((back.json && back.json.domains) || []).slice(0, 20)) {
		const t = /^([a-z][a-z0-9_]{3,31})\.t\.me$/i.exec(d);
		if (t) add(t[1], 'имя ведёт на этот кошелёк'); else rows.push(row('Домен', d));
	}
	const gifts = items.filter((i) => nftKind(i) === 'gift').length;
	if (gifts) rows.push(row('Подарков на кошельке', gifts + (items.length >= 200 ? ' среди первых 200 NFT' : '')));
	if (!seen.size) rows.push(row('Аккаунт Telegram', 'на кошельке нет открытых имён Telegram: по нему аккаунт не узнать'));
	return rows;
}
async function giftOwnerRows(ctx, slug) {
	const owner = ownerOf(await giftRows(ctx, slug));
	if (!owner) return [];
	if (owner.kind === 'shown') return [row('Показано на странице', owner.shown), row('Аккаунт Telegram', 'страница подарка не даёт ни ссылки, ни кошелька. По одному имени аккаунт не определить: тёзок много')];
	if (owner.kind === 'account') return [accountRow(owner.user, 'ссылка со страницы подарка'), ...(await profileRows(owner.user))];
	if (owner.kind === 'wallet') {
		const rows = await walletAccountRows(owner.address), first = rows.find((r) => r[0] === 'Аккаунт Telegram' && r.seek);
		return first ? [...rows, ...(await profileRows(first.seek.slice(1))), row('Что это значит', 'имя на кошельке обычно принадлежит его хозяину, но это не доказывает, кто пользуется аккаунтом: имя можно купить и не привязать')] : rows;
	}
	const head = [accountRow(owner.user, 'так владелец записан на странице подарка'), ...(await profileRows(owner.user))];
	const resolved = await tonGet('dns/' + enc(owner.user.toLowerCase() + '.t.me') + '/resolve').catch(() => null);
	const raw = resolved && resolved.json && resolved.json.wallet && resolved.json.wallet.address;
	if (!raw) return [...head, row('Кошелёк владельца', 'по имени не найден')];
	const rest = (await walletAccountRows(typeof raw === 'string' ? raw : raw.address)).filter((r) => String(r.seek || '').toLowerCase() !== '@' + owner.user.toLowerCase());
	return [...head, ...rest.filter((r) => !/нет открытых имён/.test(r[1]))];
}
const giftLinkRows = (slug) => { const name = slug.split('-')[0]; return [row('Картинка', 'открыть изображение подарка', 'https://nft.fragment.com/gift/' + enc(slug.toLowerCase()) + '.webp'), row('Соседние номера', name + '-1, ' + name + '-2 …: измените номер в строке поиска'), row('Рынок', 'подарки на Fragment', 'https://fragment.com/gifts')]; };

// ---------------------------------------------------------------- Bitcoin and Litecoin
const UTXO = { Bitcoin: { api: 'https://blockstream.info/api/', page: 'https://blockstream.info/address/', symbol: 'BTC' }, Litecoin: { api: 'https://litecoinspace.org/api/', page: 'https://litecoinspace.org/address/', symbol: 'LTC' } };
function utxoTxs(ctx, coin, a) {
	if (!ctx.txs) {
		ctx.txs = (async () => {
			const all = [];
			let url = UTXO[coin].api + 'address/' + enc(a) + '/txs';
			for (let page = 0; page < 4; page++) {
				const list = expect(await get(url));
				all.push(...list);
				const confirmed = list.filter((t) => t.status && t.status.confirmed);
				if (confirmed.length < 25) break;
				url = UTXO[coin].api + 'address/' + enc(a) + '/txs/chain/' + enc(confirmed[confirmed.length - 1].txid);
			}
			return all;
		})();
		ctx.txs.catch(() => { ctx.txs = null; });
	}
	return ctx.txs;
}
// In these ledgers one operation has many senders and receivers. For money going out the receivers are counted,
// for money coming in the senders; change returning to the same address is left out.
function utxoFlows(a, txs) {
	const moves = [], history = [];
	for (const t of txs) {
		const ins = (t.vin || []).map((i) => i.prevout).filter(Boolean), outs = t.vout || [];
		const sum = (list) => list.reduce((n, o) => n + BigInt(o.value || 0), 0n);
		const spent = sum(ins.filter((o) => o.scriptpubkey_address === a)), got = sum(outs.filter((o) => o.scriptpubkey_address === a)), net = got - spent;
		const incoming = net > 0n;
		const others = incoming ? ins : outs;
		const peers = new Map();
		for (const o of others) { const p = o.scriptpubkey_address; if (p && p !== a) peers.set(p, (peers.get(p) || 0n) + BigInt(o.value || 0)); }
		for (const [peer, value] of peers) moves.push({ peer, in: incoming, amount: incoming ? (peers.size === 1 ? net : 0n) : value });
		history.push({ time: t.status && t.status.block_time, id: t.txid, net, peers: [...peers.keys()] });
	}
	return { moves, history };
}
async function utxoHistoryRows(ctx, coin, a) {
	const { history } = utxoFlows(a, await utxoTxs(ctx, coin, a));
	return history.slice(0, 80).map((h) => {
		const r = row(h.time ? day(h.time) : 'ждёт подтверждения', (h.net > 0n ? '← получено ' : '→ отправлено ') + units(h.net < 0n ? -h.net : h.net, 8, 8) + ' ' + UTXO[coin].symbol + ' · адресов на другой стороне: ' + h.peers.length, (coin === 'Bitcoin' ? 'https://blockstream.info/tx/' : 'https://litecoinspace.org/tx/') + enc(h.id));
		r.seek = h.id;
		return dress(r, { in: h.net > 0n, amount: units(h.net < 0n ? -h.net : h.net, 8, 8) + ' ' + UTXO[coin].symbol, comment: 'адресов на другой стороне: ' + h.peers.length });
	});
}
async function utxoPeerRows(ctx, coin, a) {
	const { moves } = utxoFlows(a, await utxoTxs(ctx, coin, a));
	const rows = peerRows(moves, 8, UTXO[coin].symbol, (p) => UTXO[coin].page + enc(p));
	if (rows.length) rows.push(row('Как считано', 'суммы входящих указаны только там, где отправитель один: иначе их доли в операции неизвестны'));
	return rows;
}
async function utxoAccountRows(coin, a) {
	const j = expect(await get(UTXO[coin].api + 'address/' + enc(a))), c = j.chain_stats, s = ' ' + UTXO[coin].symbol;
	return [row('Остаток', units(BigInt(c.funded_txo_sum) - BigInt(c.spent_txo_sum), 8, 8) + s), row('Получено всего', units(c.funded_txo_sum, 8, 8) + s), row('Отправлено всего', units(c.spent_txo_sum, 8, 8) + s), row('Операций', c.tx_count)];
}

// ---------------------------------------------------------------- Ethereum (Blockscout)
const ETH_API = 'https://eth.blockscout.com/api/v2/';
const ethLink = (a) => 'https://eth.blockscout.com/address/' + enc(a);
async function ethAccountRows(a) {
	const j = expect(await get(ETH_API + 'addresses/' + enc(a))), rows = [];
	const add = (k, v, l, level) => { if (v) rows.push(row(k, v, l, level)); };
	if (j.is_scam) add('Внимание', 'обозреватель помечает этот адрес как мошеннический', '', 'bad');
	add('Остаток', units(j.coin_balance || 0, 18) + ' ETH'); add('Имя ENS', j.ens_domain_name); add('Метка обозревателя', j.name);
	add('Тип', j.is_contract ? (j.proxy_type === 'eip7702' ? 'кошелёк с делегированным кодом (EIP-7702)' : 'смарт-контракт') : 'обычный адрес');
	for (const t of j.public_tags || []) add('Метка', t.display_name || t.label);
	add('Создатель контракта', j.creator_address_hash, j.creator_address_hash && ethLink(j.creator_address_hash));
	return rows;
}
function ethTxs(ctx, a) {
	if (!ctx.txs) { ctx.txs = get(ETH_API + 'addresses/' + enc(a) + '/transactions').then((r) => expect(r).items || []); ctx.txs.catch(() => { ctx.txs = null; }); }
	return ctx.txs;
}
function ethMoves(a, txs) {
	const me = a.toLowerCase(), moves = [];
	for (const t of txs) {
		const from = t.from || {}, to = t.to || {}, incoming = String(to.hash || '').toLowerCase() === me, other = incoming ? from : to;
		if (!other.hash || other.hash.toLowerCase() === me) continue;
		moves.push({ time: Math.floor(Date.parse(t.timestamp) / 1000), in: incoming, peer: other.hash, name: other.ens_domain_name || other.name || '', scam: !!other.is_scam, amount: BigInt(t.value || 0), method: t.method || '', id: t.hash });
	}
	return moves;
}
async function ethHistoryRows(ctx, a) {
	return ethMoves(a, await ethTxs(ctx, a)).slice(0, 50).map((m) => { const r = row(m.time ? day(m.time) : 'ждёт', (m.in ? '← ' : '→ ') + units(m.amount, 18) + ' ETH' + (m.in ? ' от ' : ' на ') + (m.name || m.peer) + (m.method ? ' · ' + clip(m.method, 30) : ''), 'https://eth.blockscout.com/tx/' + enc(m.id), m.scam ? 'warn' : undefined); r.seek = m.id; return dress(r, { in: m.in, amount: units(m.amount, 18) + ' ETH', who: m.name || m.peer, comment: clip(m.method, 40) }); });
}
const ethPeerRows = async (ctx, a) => peerRows(ethMoves(a, await ethTxs(ctx, a)), 18, 'ETH', ethLink);
async function ethTokenRows(a) {
	const j = expect(await get(ETH_API + 'addresses/' + enc(a) + '/token-transfers?type=ERC-20'));
	return (j.items || []).slice(0, 50).map((t) => { const token = t.token || {}, incoming = String((t.to || {}).hash || '').toLowerCase() === a.toLowerCase(), other = (incoming ? t.from : t.to) || {}; const r = row(String(t.timestamp || '').slice(0, 16).replace('T', ' '), (incoming ? '← ' : '→ ') + units((t.total && t.total.value) || 0, Number((t.total && t.total.decimals) || token.decimals || 0)) + ' ' + clip(token.symbol, 16) + (incoming ? ' от ' : ' на ') + (other.ens_domain_name || other.name || other.hash), other.hash && ethLink(other.hash)); r.seek = other.hash; return r; });
}

// ---------------------------------------------------------------- Tron and Solana
const tronLink = (a) => 'https://tronscan.org/#/address/' + enc(a);
async function tronAccountRows(a) {
	const d = (expect(await get('https://api.trongrid.io/v1/accounts/' + enc(a))).data || [])[0];
	if (!d) return [];
	const rows = [row('Остаток', units(d.balance || 0, 6) + ' TRX')];
	if (d.create_time) rows.push(row('Создан', day(d.create_time / 1000)));
	if (d.latest_opration_time) rows.push(row('Последняя операция', day(d.latest_opration_time / 1000)));
	const tokens = (d.trc20 || []).length;
	if (tokens) rows.push(row('Токенов TRC-20', tokens));
	return rows;
}
async function tronTransfers(ctx, a) {
	if (!ctx.txs) {
		ctx.txs = get('https://apilist.tronscanapi.com/api/filter/trc20/transfers?relatedAddress=' + enc(a) + '&limit=50&start=0').then((r) => expect(r).token_transfers || []);
		ctx.txs.catch(() => { ctx.txs = null; });
	}
	return ctx.txs;
}
function tronMoves(a, list) {
	return list.map((t) => { const incoming = t.to_address === a, info = t.tokenInfo || {}, tag = incoming ? t.from_address_tag : t.to_address_tag; return { time: Math.floor((t.block_ts || 0) / 1000), in: incoming, peer: incoming ? t.from_address : t.to_address, name: (tag && (tag.from_address_tag || tag.to_address_tag)) || '', amount: BigInt(String(t.quant || 0).split('.')[0]), decimals: Number(info.tokenDecimal === undefined ? 6 : info.tokenDecimal), symbol: clip(info.tokenAbbr || '?', 16), scam: !!t.riskTransaction, id: t.transaction_id }; }).filter((m) => m.peer && m.peer !== a);
}
async function tronHistoryRows(ctx, a) {
	return tronMoves(a, await tronTransfers(ctx, a)).map((m) => { const r = row(day(m.time), (m.in ? '← ' : '→ ') + units(m.amount, m.decimals) + ' ' + m.symbol + (m.in ? ' от ' : ' на ') + (m.name || m.peer), 'https://tronscan.org/#/transaction/' + enc(m.id), m.scam ? 'warn' : undefined); r.seek = m.peer; return dress(r, { in: m.in, amount: units(m.amount, m.decimals) + ' ' + m.symbol, who: m.name || m.peer }); });
}
// sums of different tokens must not be added together: the one met most often is counted
async function tronPeerRows(ctx, a) {
	const moves = tronMoves(a, await tronTransfers(ctx, a));
	if (!moves.length) return [];
	const seen = new Map(); for (const m of moves) seen.set(m.symbol, (seen.get(m.symbol) || 0) + 1);
	const main = [...seen].sort((x, y) => y[1] - x[1])[0][0], list = moves.filter((m) => m.symbol === main);
	return [...peerRows(list, list[0].decimals, main, tronLink), row('Как считано', 'последние переводы токенов; здесь только ' + main + ', чтобы не складывать разные монеты')];
}
async function solana(method, params) {
	const r = await requestUrl({ url: 'https://api.mainnet-beta.solana.com', method: 'POST', throw: false, contentType: 'application/json', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
	if (r.status !== 200) throw badAnswer(r.status);
	const j = JSON.parse(r.text);
	if (j.error) throw new Error(clip(j.error.message, 120));
	return j.result;
}
async function solanaRows(a) {
	const [balance, sigs] = [await solana('getBalance', [a]), await solana('getSignaturesForAddress', [a, { limit: 25 }])];
	return [row('Остаток', units(balance.value, 9) + ' SOL'), ...(sigs || []).map((s) => row(s.blockTime ? day(s.blockTime) : '—', s.err ? 'операция с ошибкой' : 'операция', 'https://solscan.io/tx/' + enc(s.signature)))];
}

// ---------------------------------------------------------------- one operation by its hash
async function txRows(hash) {
	if (/^0x/i.test(hash)) {
		const r = await get(ETH_API + 'transactions/' + enc(hash));
		if (r.status === 404) return [];
		const t = expect(r), rows = [row('Сеть', 'Ethereum', 'https://eth.blockscout.com/tx/' + enc(hash)), row('Статус', t.status || '—'), row('Сумма', units(t.value || 0, 18) + ' ETH')];
		if (t.timestamp) rows.push(row('Время', String(t.timestamp).slice(0, 19).replace('T', ' ')));
		for (const [label, side] of [['Отправитель', t.from], ['Получатель', t.to]]) if (side && side.hash) { const x = row(label, side.hash, ethLink(side.hash)); x.seek = side.hash; rows.push(x); }
		if (t.method) rows.push(row('Метод', t.method));
		return rows;
	}
	const rows = [];
	const [btc, ton, tron] = await Promise.all([get('https://blockstream.info/api/tx/' + enc(hash)).catch(() => null), tonGet('events/' + enc(hash)).catch(() => null), get('https://apilist.tronscanapi.com/api/transaction-info?hash=' + enc(hash)).catch(() => null)]);
	if (btc && btc.status === 200 && btc.json) {
		rows.push(row('Сеть', 'Bitcoin', 'https://blockstream.info/tx/' + enc(hash)));
		if (btc.json.status && btc.json.status.block_time) rows.push(row('Время', day(btc.json.status.block_time)));
		for (const [label, list] of [['Откуда', (btc.json.vin || []).map((i) => i.prevout).filter(Boolean)], ['Куда', btc.json.vout || []]]) for (const o of list.slice(0, 30)) if (o.scriptpubkey_address) { const x = row(label, o.scriptpubkey_address + ' · ' + units(o.value, 8, 8) + ' BTC'); x.seek = o.scriptpubkey_address; rows.push(x); }
	}
	if (ton && ton.status === 200 && ton.json) {
		rows.push(row('Сеть', 'TON', 'https://tonviewer.com/transaction/' + enc(hash)), row('Время', day(ton.json.timestamp)));
		for (const act of ton.json.actions || []) { const p = act.simple_preview || {}; rows.push(row(p.name || act.type, clip(p.description, 160))); const b = act[act.type] || {}; for (const [label, side] of [['Отправитель', b.sender], ['Получатель', b.recipient]]) if (side && side.address) { const f = tonFriendly(side.address), x = row(label, (side.name ? side.name + ' · ' : '') + f, tonLink(f)); x.seek = f; rows.push(x); } }
	}
	if (tron && tron.status === 200 && tron.json && tron.json.hash) {
		rows.push(row('Сеть', 'Tron', 'https://tronscan.org/#/transaction/' + enc(hash)));
		if (tron.json.timestamp) rows.push(row('Время', day(tron.json.timestamp / 1000)));
		for (const [label, a] of [['Отправитель', tron.json.ownerAddress], ['Получатель', tron.json.toAddress]]) if (a) { const x = row(label, a, tronLink(a)); x.seek = a; rows.push(x); }
	}
	return rows;
}

// ---------------------------------------------------------------- which wallet checks apply
function walletChecks(coin) {
	const mk = (id, title, source, run, draw) => check(id, title, source, run, draw);
	const first = mk('wallet', 'Адрес', 'считается на этом компьютере', async (v) => walletRows(v));
	if (coin === 'TON') return [
		mk('account', 'Кошелёк', 'tonapi.io', (v, ctx) => tonAccountRows(ctx, v), 'stats'),
		mk('nfts', 'Подарки Telegram и NFT', 'tonapi.io', (v, ctx) => tonNftRows(ctx, v), 'gallery'),
		mk('peers', 'С кем были переводы', 'по последним 100 событиям, tonapi.io', (v, ctx) => tonPeerRows(ctx, v), 'peers'),
		mk('history', 'Операции', 'tonapi.io', (v, ctx) => tonHistoryRows(ctx, v), 'timeline'),
		mk('tokens', 'Токены', 'tonapi.io', (v, ctx) => tonTokenRows(ctx, v), 'tokens'),
	];
	if (UTXO[coin]) return [first,
		mk('account', 'Остаток и обороты', UTXO[coin].api.split('/')[2], (v) => utxoAccountRows(coin, v), 'stats'),
		mk('peers', 'С кем были переводы', 'по последним операциям, до 100', (v, ctx) => utxoPeerRows(ctx, coin, v), 'peers'),
		mk('history', 'Операции', UTXO[coin].api.split('/')[2], (v, ctx) => utxoHistoryRows(ctx, coin, v), 'timeline'),
	];
	if (coin === 'Ethereum и совместимые сети') return [first,
		mk('account', 'Адрес в Ethereum', 'eth.blockscout.com', (v) => ethAccountRows(v), 'stats'),
		mk('peers', 'С кем были переводы', 'по последним 50 операциям', (v, ctx) => ethPeerRows(ctx, v), 'peers'),
		mk('history', 'Операции', 'eth.blockscout.com', (v, ctx) => ethHistoryRows(ctx, v), 'timeline'),
		mk('tokens', 'Переводы токенов', 'eth.blockscout.com', (v) => ethTokenRows(v)),
	];
	if (coin === 'Tron') return [first,
		mk('account', 'Кошелёк Tron', 'api.trongrid.io', (v) => tronAccountRows(v), 'stats'),
		mk('peers', 'С кем были переводы', 'по последним 50 переводам, tronscan', (v, ctx) => tronPeerRows(ctx, v), 'peers'),
		mk('history', 'Переводы токенов', 'tronscan', (v, ctx) => tronHistoryRows(ctx, v), 'timeline'),
	];
	if (coin === 'Solana') return [first, mk('account', 'Остаток и операции', 'api.mainnet-beta.solana.com', (v) => solanaRows(v))];
	return [first];
}
const allWalletChecks = () => ['TON', 'Bitcoin', 'Ethereum и совместимые сети', 'Tron', 'Solana', 'Litecoin'].map((coin) => [coin, walletChecks(coin)]);

// ---------------------------------------------------------------- what runs for what
// groups: 'passive' runs on "Найти" and never touches the checked site; 'visit' opens the site like a browser would;
// 'audit' looks for weak spots and starts only after the owner's permission is confirmed.
const check = (id, title, source, run, draw) => ({ id, title, source, run, draw });
const CHECKS = {
	domain: [
		check('dns', 'DNS', 'dns.google', (v) => dnsRows(v)),
		check('rdap', 'Регистрация', 'rdap.org', (v) => rdap('domain', v)),
		check('mail', 'Защита почты', 'dns.google', (v) => mailRows(v)),
		check('dnssec', 'DNSSEC и CAA', 'dns.google', (v) => dnssecRows(v)),
		check('host', 'Серверы и порты', 'dns.google, Shodan InternetDB', (v) => hostRows(v)),
		check('subs', 'Поддомены', 'crt.sh, CertSpotter, HackerTarget', (v) => subdomainRows(v), 'names'),
		check('wayback', 'Веб-архив', 'archive.org', (v) => waybackRows(v)),
		check('services', 'Подключённые сервисы', 'TXT-записи, dns.google', (v) => serviceRows(v)),
		check('standing', 'Рейтинг и HTTPS', 'tranco-list.eu, hstspreload.org', (v) => standingRows(v)),
		check('neighbours', 'Соседи по серверу', 'api.hackertarget.com', (v) => domainNeighbourRows(v), 'names'),
		check('lookalike', 'Похожие домены', 'DNS-проверка похожих имён, dns.google', (v) => lookalikeRows(v), 'checks'),
		check('urlscan', 'Снимки сайта', 'urlscan.io', (v) => urlscanRows(v)),
		check('threat', 'Угрозы', 'URLhaus и встроенный список', async (v, ctx) => (ctx.keys.urlhaus ? await urlhausRows(v, ctx.keys.urlhaus) : [row('URLhaus', 'нужен бесплатный ключ: добавьте его в настройках расширения (кнопка с шестерёнкой)', 'https://auth.abuse.ch/')]).concat([disposableRow(v)])),
	],
	visit: [
		check('answer', 'Ответ сайта', 'запрос к самому сайту', (v, ctx) => answerRows(ctx, v)),
		check('protect', 'Защитные заголовки', 'главная страница сайта', (v, ctx) => protectionRows(ctx, v), 'checks'),
		check('tls', 'TLS-сертификат', 'соединение с сайтом', (v, ctx) => tlsRows(ctx, v)),
		check('files', 'Открытые описания', 'security.txt, robots.txt, sitemap', (v, ctx) => publicFileRows(ctx, v)),
	],
	audit: [
		check('paths', 'Открытые служебные файлы', PATHS.length + ' частых путей', (v, ctx) => exposedRows(ctx, v), 'checks'),
		check('keys', 'Ключи в JavaScript', 'скрипты самого сайта', (v, ctx) => scriptKeyRows(ctx, v), 'checks'),
		check('cors', 'CORS', 'запрос с чужим Origin', (v, ctx) => corsRows(ctx, v), 'checks'),
		check('methods', 'Методы сервера', 'запрос OPTIONS', (v, ctx) => methodRows(ctx, v), 'checks'),
		check('takeover', 'Перехват поддоменов', 'CNAME до 80 имён', (v, ctx) => takeoverRows(ctx, v), 'checks'),
	],
	ip: [
		check('geo', 'Где находится', 'ipwho.is', (v) => geoRows(v)),
		check('ptr', 'Обратная запись', 'dns.google', async (v) => (await dns(reverseName(v), 'PTR')).map((x) => row('PTR', x.replace(/\.$/, '')))),
		check('net', 'Сеть', 'rdap.org', (v) => rdap('ip', v)),
		check('routing', 'Маршрутизация и жалобы', 'stat.ripe.net', (v) => routingRows(v)),
		check('neighbours', 'Сайты на этом адресе', 'api.hackertarget.com', (v) => neighbourRows(v), 'names'),
		check('ports', 'Порты и программы', 'Shodan InternetDB', (v) => internetDbRows(v)),
		check('epss', 'Уязвимости по EPSS', 'InternetDB и first.org', (v) => epssRows(v), 'checks'),
		check('bl', 'Чёрные списки', 'ваш DNS-сервер', (v) => blocklistRows(v), 'checks'),
		check('tor', 'Tor', 'dnsel.torproject.org', (v) => torRows(v)),
	],
	email: [
		check('maildomain', 'Почтовый домен', 'dns.google', (v) => emailDomainRows(v), 'checks'),
		check('breaches', 'Утечки', 'XposedOrNot: туда уходит адрес', (v) => breachRows(v)),
		check('gravatar', 'Gravatar', 'gravatar.com: уходит хэш адреса', (v) => gravatarRows(v), 'people'),
		check('ghmail', 'GitHub', 'поиск GitHub: туда уходит адрес', (v) => githubByEmailRows(v)),
	],
	user: [
		check('accounts', 'Учётные записи', 'открытые API и страницы сайтов', (v) => accountRows(v), 'accounts'),
		check('byhand', 'Проверить вручную', 'открывается в браузере по нажатию', async (v) => byHandRows(v)),
		check('ghuser', 'Профиль GitHub', 'api.github.com', (v) => githubProfileRows(v), 'people'),
		check('keybase', 'Подтверждения Keybase', 'keybase.io', (v) => keybaseRows(v)),
		check('sshkeys', 'SSH-ключи на GitHub', 'github.com', (v) => sshKeyRows(v)),
	],
	phone: [
		check('phone', 'Что говорит сам номер', 'считается на этом компьютере', async (v) => phoneRows(v)),
		check('phonelinks', 'Проверить вручную', 'открывается в браузере по нажатию', async (v) => phoneLinkRows(v)),
	],
	crypto: [],
	tx: [
		check('tx', 'Операция', 'blockstream.info, eth.blockscout.com, tonapi.io, tronscan', (v) => txRows(v)),
	],
	gift: [
		check('gift', 'Подарок Telegram', 'открытая страница t.me', (v, ctx) => giftRows(ctx, v), 'gift'),
		check('giftowner', 'Аккаунты владельца', 't.me и tonapi.io, только открытые данные', (v, ctx) => giftOwnerRows(ctx, v), 'people'),
		check('giftlinks', 'Ещё о подарке', 'открывается в браузере по нажатию', async (v) => giftLinkRows(v)),
	],
	text: [],
};
// the checks of one search; for a wallet they depend on the network its address belongs to
const checksFor = (type, v) => (type === 'crypto' ? walletChecks(coinOf(v)) : CHECKS[type] || []);

// ---------------------------------------------------------------- saving: a note or board cards, wherever the user says
const today = (d) => [d.getFullYear(), d.getMonth() + 1, d.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
const fileName = (s) => String(s).replace(/[\\/:*?"<>|#^[\]\u0000-\u001f]+/g, '_').replace(/^[.\s]+|[.\s]+$/g, '').slice(0, 60) || 'OSINT';
// a folder typed by hand stays inside the vault and out of the hidden folders
const folderPath = (s) => String(s || '').split(/[\\/]+/).map((p) => p.replace(/[:*?"<>|#^[\]\u0000-\u001f]+/g, '_').replace(/^[.\s]+|[.\s]+$/g, '')).filter(Boolean).join('/');
const inFolder = (folder, name) => (folder ? folder + '/' : '') + name;

const vaultFolders = (app) => (app.vault.getAllFolders ? app.vault.getAllFolders() : app.vault.getAllLoadedFiles().filter((f) => f.children)).map((f) => (f.path === '/' ? '' : f.path)).sort((a, b) => a.localeCompare(b, 'ru'));
const vaultFiles = (app, ext) => app.vault.getFiles().filter((f) => f.extension === ext).map((f) => f.path).sort((a, b) => a.localeCompare(b, 'ru'));
const boardsReady = () => !!(window.__bsBoard && window.__bsBoard.append);

async function ensureFolder(app, folder) {
	let at = '';
	for (const part of folder.split('/').filter(Boolean)) {
		at = inFolder(at, part);
		if (!(await app.vault.adapter.exists(at))) await app.vault.createFolder(at);
	}
}
async function freePath(app, folder, name, ext) {
	let path = inFolder(folder, name + '.' + ext);
	for (let n = 2; await app.vault.adapter.exists(path); n++) path = inFolder(folder, name + ' ' + n + '.' + ext);
	return path;
}

// `dest`: { to: 'note'|'board', folder, target ('' = a new file), name, single, attach, open }; `data`: { subject, kind, sections }
async function deliver(app, dest, data) {
	const now = new Date(), when = now.toLocaleString('ru-RU');
	if (dest.to === 'board') {
		if (!boardsReady()) throw new Error('эта версия Basalt не умеет принимать карточки, обновите приложение');
		let path = dest.target, fresh = false;
		if (!path) {
			const folder = folderPath(dest.folder);
			await ensureFolder(app, folder);
			path = await freePath(app, folder, fileName(dest.name || data.subject), 'board');
			await app.vault.create(path, '{}');
			fresh = true;
		} else if (!(await app.vault.adapter.exists(path))) throw new Error('доска «' + path + '» не найдена');
		const cards = boardCards(data.subject, data.kind, data.sections, when, dest.single);
		if (data.picture && !dest.single && dest.picture !== false) {
			const img = await pictureData(data.picture).catch(() => null);
			if (img) Object.assign(cards[0], { img, ratio: 1 });
		}
		await window.__bsBoard.append(path, cards, { attach: !fresh && dest.attach, attachTo: !fresh ? dest.attachTo : null, reveal: dest.open, back: dest.back });
		return path;
	}
	let path = dest.target;
	if (path) {
		const file = app.vault.getAbstractFileByPath(path);
		if (!file) throw new Error('заметка «' + path + '» не найдена');
		await app.vault.process(file, (old) => old.replace(/\s*$/, '') + (old.trim() ? '\n\n' : '') + report(data.subject, data.sections, when));
	} else {
		const folder = folderPath(dest.folder);
		await ensureFolder(app, folder);
		path = await freePath(app, folder, fileName(dest.name || data.subject + ' ' + today(now)), 'md');
		await app.vault.create(path, report(data.subject, data.sections, when));
	}
	if (dest.open) await app.workspace.getLeaf('tab').openFile(app.vault.getAbstractFileByPath(path));
	return path;
}
// "saved" with a way to get there
function savedNotice(app, path) {
	const n = new Notice('Сохранено: ' + path, 8000), el = n.noticeEl || n.containerEl;
	if (!el) return;
	const b = el.createEl('button', { text: 'Открыть', cls: 'bos-notice-open' });
	b.addEventListener('click', async (e) => {
		e.stopPropagation(); n.hide();
		const file = app.vault.getAbstractFileByPath(path);
		if (file) await app.workspace.getLeaf('tab').openFile(file);
	});
}

const destLabel = (d) => (d.to === 'board' ? 'доска ' : 'заметка ') + (d.target ? d.target.replace(/\.(md|board)$/, '') : 'новая в ' + (folderPath(d.folder) || 'корне'));

class SaveModal extends Modal {
	constructor(plugin, data, done) { super(plugin.app); this.plugin = plugin; this.data = data; this.done = done; }

	onOpen() {
		const { app } = this, last = this.plugin.data.last || {};
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Куда сохранить');
		const c = this.contentEl;
		const picked = new Set(this.data.sections.map((s, i) => i));
		const dest = { to: last.to === 'board' && boardsReady() ? 'board' : 'note', folder: last.folder === undefined ? 'OSINT' : last.folder, target: '', name: '', single: !!last.single, attach: true, open: last.open !== false };
		if (last.target && app.vault.getAbstractFileByPath(last.target)) dest.target = last.target;

		const tabs = c.createDiv({ cls: 'bos-seg' });
		const form = c.createDiv({ cls: 'bos-form' });
		const field = (label) => { const f = form.createDiv({ cls: 'bos-field' }); f.createDiv({ text: label, cls: 'bos-label' }); return f; };
		const select = (parent, options, value, change) => {
			const el = parent.createEl('select', { cls: 'dropdown' });
			for (const [v, t] of options) el.createEl('option', { text: t, attr: { value: v } });
			el.value = options.some((o) => o[0] === value) ? value : options[0][0];
			el.addEventListener('change', () => change(el.value));
			return el;
		};
		const toggle = (parent, text, value, change) => {
			const l = parent.createEl('label', { cls: 'bos-check' }), i = l.createEl('input', { type: 'checkbox' });
			i.checked = value; l.createSpan({ text }); i.addEventListener('change', () => change(i.checked));
		};

		const draw = () => {
			form.empty();
			const board = dest.to === 'board', ext = board ? 'board' : 'md';
			const files = vaultFiles(app, ext);
			if (dest.target && !files.includes(dest.target)) dest.target = '';
			select(field(board ? 'Доска' : 'Заметка'), [['', board ? '＋ Новая доска' : '＋ Новая заметка'], ...files.map((p) => [p, p.replace(/\.(md|board)$/, '') + (board ? '' : ' — дописать в конец')])], dest.target, (v) => { dest.target = v; draw(); });
			if (!dest.target) {
				const f = field('Папка');
				const input = f.createEl('input', { type: 'text', value: dest.folder, attr: { placeholder: 'корень хранилища; новую подпапку можно вписать: OSINT/сайты', spellcheck: 'false', list: 'bos-folders' } });
				const list = f.createEl('datalist', { attr: { id: 'bos-folders' } });
				for (const p of vaultFolders(app).filter(Boolean)) list.createEl('option', { attr: { value: p } });
				input.addEventListener('input', () => { dest.folder = input.value; });
				const chips = f.createDiv({ cls: 'bos-folder-chips' });
				for (const p of ['', ...vaultFolders(app).filter(Boolean).slice(0, 8)]) chips.createEl('button', { text: p || 'корень', cls: 'bos-chip is-link' }).addEventListener('click', () => { dest.folder = p; input.value = p; });
				const n = field('Название');
				const name = n.createEl('input', { type: 'text', value: dest.name, attr: { placeholder: fileName(this.data.subject + (board ? '' : ' ' + today(new Date()))), spellcheck: 'false' } });
				name.addEventListener('input', () => { dest.name = name.value; });
			}
			if (board) {
				select(field('Вид'), [['', 'Тема и отдельная карточка на каждый раздел, со связями'], ['1', 'Всё в одной карточке']], dest.single ? '1' : '', (v) => { dest.single = v === '1'; });
				if (dest.target && window.__bsBoard.selected(dest.target)) toggle(form, 'Соединить с выделенной на этой доске карточкой', dest.attach, (v) => { dest.attach = v; });
				if (this.data.picture && !dest.single) toggle(form, 'Картинка на главной карточке', dest.picture !== false, (v) => { dest.picture = v; });
			}
			toggle(form, 'Открыть после сохранения', dest.open, (v) => { dest.open = v; });
		};
		for (const [key, name, label] of [['note', 'lucide-file-text', 'В заметку'], ['board', 'lucide-layout-dashboard', 'На доску']]) {
			const b = button(tabs, name, label);
			if (key === 'board' && !boardsReady()) { b.disabled = true; b.setAttribute('title', 'Нужна более новая версия Basalt'); }
			b.toggleClass('is-on', dest.to === key);
			b.addEventListener('click', () => { if (dest.to === key) return; dest.to = key; dest.target = ''; for (const x of tabs.children) x.toggleClass('is-on', x === b); draw(); });
		}
		draw();

		if (this.data.sections.length > 1) {
			const parts = c.createDiv({ cls: 'bos-field' });
			parts.createDiv({ text: 'Что сохранить', cls: 'bos-label' });
			const list = parts.createDiv({ cls: 'bos-parts' });
			this.data.sections.forEach((s, i) => toggle(list, s.title + (s.error ? ' (не получено)' : ' · ' + s.rows.length), true, (v) => { if (v) picked.add(i); else picked.delete(i); }));
		}

		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		button(foot, '', 'Отмена').addEventListener('click', () => this.close());
		const ok = button(foot, 'lucide-check', 'Сохранить', 'mod-cta');
		ok.addEventListener('click', async () => {
			const sections = this.data.sections.filter((s, i) => picked.has(i));
			if (!sections.length) { new Notice('Отметьте хотя бы один раздел'); return; }
			ok.disabled = true;
			try {
				const path = await deliver(app, dest, Object.assign({}, this.data, { sections }));
				// the next "same place" goes into the file that was just made
				await this.plugin.remember(Object.assign({}, dest, { target: path, name: '' }));
				if (dest.open) new Notice('Сохранено: ' + path, 4000); else savedNotice(app, path);
				this.close(); if (this.done) this.done();
			} catch (e) { ok.disabled = false; new Notice('Не сохранено: ' + e.message, 6000); }
		});
	}

	onClose() { this.contentEl.empty(); }
}

const KEY_FIELDS = [
	['urlhaus', 'URLhaus', 'Проверка домена по базе вредоносных адресов. Без ключа этот раздел не работает.', 'https://auth.abuse.ch/'],
	['tonapi', 'TonAPI', 'Кошельки TON и подарки. Необязателен: без него запросы идут по одному в секунду.', 'https://tonconsole.com/'],
	['urlscan', 'urlscan.io', 'Снимки сайта. Необязателен: без него сервис чаще отвечает «слишком много запросов».', 'https://urlscan.io/user/signup'],
	['github', 'GitHub', 'Профили и поиск. Необязателен: поднимает лимит запросов. Хватает токена без каких-либо прав.', 'https://github.com/settings/tokens'],
];

function keyFields(plugin, parent, saved) {
	const values = Object.assign({}, plugin.data.keys);
	for (const [id, title, what, where] of KEY_FIELDS) {
		const f = parent.createDiv({ cls: 'bos-field bos-key' });
		const head = f.createDiv({ cls: 'bos-key-head' });
		head.createSpan({ text: title, cls: 'bos-key-name' });
		head.createSpan({ text: plugin.data.keys[id] ? 'ключ сохранён' : 'не задан', cls: 'bos-key-state' + (plugin.data.keys[id] ? ' is-set' : '') });
		link(head, 'где получить', where);
		f.createDiv({ text: what, cls: 'bos-muted' });
		const line = f.createDiv({ cls: 'bos-key-line' });
		const input = line.createEl('input', { type: 'password', value: values[id] || '', attr: { spellcheck: 'false', autocomplete: 'off', placeholder: 'вставьте ключ', 'aria-label': 'Ключ ' + title } });
		input.addEventListener('input', () => { values[id] = input.value.trim(); });
		tool(line, 'lucide-eye', 'Показать или скрыть', () => { input.type = input.type === 'password' ? 'text' : 'password'; });
	}
	const pics = parent.createEl('label', { cls: 'bos-check bos-images' }), box = pics.createEl('input', { type: 'checkbox' });
	box.checked = plugin.data.images !== false;
	pics.createSpan({ text: 'Показывать картинки (NFT, подарки, аватары). Их серверы увидят ваш IP: fragment.com, tonapi.io, Telegram, GitHub, Gravatar' });
	box.addEventListener('change', async () => { plugin.data.images = box.checked; await plugin.saveData(plugin.data); });
	parent.createDiv({ text: 'Ключи лежат без шифрования в data.json расширения внутри хранилища: если оно синхронизируется или раздаётся, они уедут вместе с ним. Каждый ключ отправляется только своему сервису.', cls: 'bos-muted bos-foot' });
	const foot = parent.createDiv({ cls: 'bos-foot-buttons' });
	button(foot, 'lucide-check', 'Сохранить ключи', 'mod-cta').addEventListener('click', async () => {
		const bad = Object.values(values).some((v) => v && !/^[\x21-\x7e]{8,4096}$/.test(v));
		if (bad) { new Notice('В одном из ключей есть пробелы или посторонние знаки'); return; }
		await plugin.saveKeys(values);
		new Notice('Ключи сохранены', 2500);
		if (saved) saved();
	});
}

class KeysModal extends Modal {
	constructor(plugin) { super(plugin.app); this.plugin = plugin; }
	onOpen() {
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Настройки OSINT');
		keyFields(this.plugin, this.contentEl, () => this.close());
	}
	onClose() { this.contentEl.empty(); }
}

// ---------------------------------------------------------------- pictures
// A picture is loaded only from the services the data itself comes from: an address found in somebody's NFT must not
// make this computer visit a server of the stranger who made it.
const IMAGE_HOSTS = [/^nft\.fragment\.com$/, /^cache\.tonapi\.io$/, /(^|\.)telesco\.pe$/, /(^|\.)cdn-telegram\.org$/, /^avatars\.githubusercontent\.com$/, /^(www\.|secure\.|\d\.)?gravatar\.com$/];
function safeImage(url) {
	if (typeof url !== 'string' || url.length > 2000) return '';
	let u; try { u = new URL(url); } catch (e) { return ''; }
	return u.protocol === 'https:' && !u.username && !u.port && IMAGE_HOSTS.some((re) => re.test(u.hostname)) ? u.href : '';
}
// what a row carries for the eye only; notes, cards and the API are made of the row's text
const dress = (r, media) => { r.media = media; return r; };
const short = (a) => (String(a).length > 20 ? String(a).slice(0, 8) + '…' + String(a).slice(-6) : String(a));
const letterOf = (s) => ((String(s || '').match(/[\p{L}\p{N}]/u) || ['•'])[0]).toUpperCase();
const hueOf = (s) => [...String(s)].reduce((n, ch) => (n * 31 + ch.codePointAt(0)) % 360, 7);

// a picture with a coloured letter underneath, which stays when there is no picture or it does not load
function picture(parent, url, label, cls, view) {
	const box = parent.createDiv({ cls: 'bos-pic ' + (cls || '') });
	box.style.setProperty('--hue', String(hueOf(label)));
	box.createSpan({ text: letterOf(label), cls: 'bos-pic-letter', attr: { 'aria-hidden': 'true' } });
	const src = view && view.plugin.data.images === false ? '' : safeImage(url);
	if (src) {
		const img = box.createEl('img', { attr: { alt: '', referrerpolicy: 'no-referrer', loading: 'lazy', decoding: 'async' } });
		img.addEventListener('load', () => box.addClass('is-loaded'));
		img.addEventListener('error', () => img.remove());
		img.src = src;
	}
	return box;
}
function checkButton(parent, target, view) {
	if (target && target !== view.subject) tool(parent, 'lucide-scan-search', 'Проверить ' + target, () => view.lookup(target));
}

// big numbers first, the rest as a table
const TILE_NAMES = new Set(['Остаток', 'Получено всего', 'Отправлено всего', 'Операций', 'Состояние', 'Имя ENS', 'Метка обозревателя', 'Создан', 'Последняя активность', 'Последняя операция', 'Токенов TRC-20']);
function drawStats(body, rows, view) {
	const tiles = rows.filter((r) => TILE_NAMES.has(r[0])), rest = rows.filter((r) => !TILE_NAMES.has(r[0]));
	if (tiles.length) {
		const grid = body.createDiv({ cls: 'bos-stats' });
		for (const r of tiles) {
			const t = grid.createDiv({ cls: 'bos-stat' + (r[0] === 'Остаток' ? ' is-main' : '') });
			t.createDiv({ text: r[0], cls: 'bos-stat-name' });
			value(t, r[1], 'bos-stat-value');
		}
	}
	if (rest.length) drawRows(body, rest, view);
}

const GALLERY = [['all', 'Всё'], ['gift', 'Подарки'], ['username', 'Имена'], ['number', 'Номера'], ['other', 'NFT']];
function drawGallery(body, rows, view) {
	const items = rows.filter((r) => r.media), notes = rows.filter((r) => !r.media);
	if (!items.length) { drawRows(body, rows, view); return; }
	const counts = new Map(); for (const r of items) counts.set(r.media.kind, (counts.get(r.media.kind) || 0) + 1);
	const bar = body.createDiv({ cls: 'bos-gallery-bar' });
	const grid = body.createDiv({ cls: 'bos-gallery' });
	let kind = 'all', query = '', limit = 60;
	let more = null, search = null;
	const draw = () => {
		grid.empty();
		const list = items.filter((r) => (kind === 'all' || r.media.kind === kind) && (!query || r[1].toLowerCase().includes(query)));
		for (const r of list.slice(0, limit)) {
			const m = r.media, tile = grid.createDiv({ cls: 'bos-nft is-' + m.kind + (r[3] ? ' is-' + r[3] : '') });
			picture(tile, m.img, m.title, 'bos-nft-pic', view);
			const info = tile.createDiv({ cls: 'bos-nft-info' });
			info.createDiv({ text: m.title, cls: 'bos-nft-title' });
			for (const [k, v] of (m.traits || []).slice(0, 3)) { const t = info.createDiv({ cls: 'bos-trait' }); t.createSpan({ text: k }); t.createSpan({ text: v }); }
			if (!(m.traits || []).length) info.createDiv({ text: m.sub || '', cls: 'bos-muted' });
			const acts = tile.createDiv({ cls: 'bos-nft-acts' });
			if (r[2]) link(acts, 'открыть', r[2]);
			checkButton(acts, m.target, view);
			tool(acts, 'lucide-copy', 'Скопировать', () => copy(r[1] + (r[2] ? ' ' + r[2] : ''), m.title));
		}
		if (!list.length) grid.createDiv({ text: 'Ничего не подходит.', cls: 'bos-muted' });
		more.style.display = list.length > limit ? '' : 'none';
		more.setText('Показать ещё ' + Math.min(60, list.length - limit));
	};
	if (counts.size > 1) for (const [id, label] of GALLERY) {
		const n = id === 'all' ? items.length : counts.get(id);
		if (!n) continue;
		const b = bar.createEl('button', { text: label + ' ' + n, cls: 'bos-chip is-link' + (id === 'all' ? ' is-on' : ''), attr: { 'data-kind': id } });
		b.addEventListener('click', () => { kind = id; limit = 60; for (const x of bar.querySelectorAll('button')) x.classList.toggle('is-on', x === b); draw(); });
	}
	if (items.length > 12) {
		search = bar.createEl('input', { type: 'text', cls: 'bos-gallery-filter', attr: { placeholder: 'Название, модель, фон', spellcheck: 'false', 'aria-label': 'Фильтр' } });
		search.addEventListener('input', () => { query = search.value.trim().toLowerCase(); limit = 60; draw(); });
	}
	more = body.createEl('button', { cls: 'bos-chip is-link bos-more' });
	more.addEventListener('click', () => { limit += 60; draw(); });
	for (const n of notes) body.createDiv({ text: n[0] + ': ' + n[1], cls: 'bos-muted bos-foot' });
	draw();
}

function drawTokens(body, rows, view) {
	const list = body.createDiv({ cls: 'bos-tokens' });
	for (const r of rows) {
		const m = r.media || { title: r[0], amount: r[1] };
		const line = list.createDiv({ cls: 'bos-token' + (r[3] ? ' is-' + r[3] : '') });
		picture(line, m.img, m.title, 'is-round', view);
		const name = line.createDiv({ cls: 'bos-token-name' });
		name.createDiv({ text: m.title }); if (m.sub) name.createDiv({ text: m.sub, cls: 'bos-muted' });
		value(line, m.amount || r[1], 'bos-token-amount');
		if (r[2]) link(line, 'открыть', r[2]);
	}
}

// who the wallet dealt with: a bar shows how often, two colours which way
function drawPeers(body, rows, view) {
	const peers = rows.filter((r) => r.peer), notes = rows.filter((r) => !r.peer);
	if (!peers.length) { drawRows(body, rows, view); return; }
	const most = Math.max(...peers.map((r) => r.peer.inN + r.peer.outN));
	const list = body.createDiv({ cls: 'bos-people' });
	for (const r of peers) {
		const p = r.peer, line = list.createDiv({ cls: 'bos-peer' + (p.scam ? ' is-bad' : '') });
		picture(line, p.icon, p.name || p.address, 'is-round', view);
		const mid = line.createDiv({ cls: 'bos-peer-mid' });
		const head = mid.createDiv({ cls: 'bos-peer-head' });
		if (p.name) head.createSpan({ text: p.name, cls: 'bos-peer-name' });
		const a = value(head, short(p.address), 'bos-peer-address'); a.setAttribute('title', p.address); a.onclick = (e) => { e.stopImmediatePropagation(); copy(p.address, 'Адрес'); };
		if (p.scam) head.createSpan({ text: 'мошеннический по метке обозревателя', cls: 'bos-badge is-bad' });
		const flow = mid.createDiv({ cls: 'bos-flow' });
		if (p.inN) flow.createSpan({ text: '↓ ' + p.inN + (p.inAmount ? ' · ' + p.inAmount : ''), cls: 'bos-badge is-in', attr: { title: 'получено от него: раз и сумма' } });
		if (p.outN) flow.createSpan({ text: '↑ ' + p.outN + (p.outAmount ? ' · ' + p.outAmount : ''), cls: 'bos-badge is-out', attr: { title: 'отправлено ему: раз и сумма' } });
		const bar = mid.createDiv({ cls: 'bos-meter' });
		bar.createSpan({ cls: 'is-in' }).style.width = (100 * p.inN) / most + '%';
		bar.createSpan({ cls: 'is-out' }).style.width = (100 * p.outN) / most + '%';
		const acts = line.createDiv({ cls: 'bos-peer-acts' });
		checkButton(acts, p.address, view);
		if (r[2]) link(acts, 'открыть', r[2]);
	}
	for (const n of notes) body.createDiv({ text: n[0] + ': ' + n[1], cls: 'bos-muted bos-foot' });
	const graph = button(body.createDiv({ cls: 'bos-peer-actions' }), 'lucide-workflow', 'Граф связей на новую доску');
	if (!boardsReady()) graph.disabled = true;
	graph.addEventListener('click', async () => { graph.disabled = true; try { await view.graph(rows); } catch (e) { new Notice('Граф не создан: ' + e.message, 6000); } graph.disabled = false; });
}

function drawTimeline(body, rows, view) {
	const list = body.createDiv({ cls: 'bos-timeline' });
	let day = '';
	for (const r of rows) {
		const m = r.media;
		if (!m) { list.createDiv({ text: r[0] + ': ' + r[1], cls: 'bos-muted bos-foot' }); continue; }
		const date = String(r[0]).slice(0, 10);
		if (date !== day) { day = date; list.createDiv({ text: date, cls: 'bos-day' }); }
		const line = list.createDiv({ cls: 'bos-op ' + (m.in ? 'is-in' : 'is-out') + (r[3] ? ' is-' + r[3] : '') });
		icon(line, m.in ? 'lucide-arrow-down-left' : 'lucide-arrow-up-right', 'bos-op-arrow');
		const mid = line.createDiv({ cls: 'bos-op-mid' });
		const head = mid.createDiv({ cls: 'bos-op-head' });
		value(head, m.amount, 'bos-op-amount');
		if (m.who) head.createSpan({ text: (m.in ? 'от ' : 'на ') + short(m.who), cls: 'bos-muted', attr: { title: m.who } });
		if (m.comment) mid.createDiv({ text: m.comment, cls: 'bos-op-comment' });
		line.createSpan({ text: String(r[0]).slice(11), cls: 'bos-op-time' });
		const acts = line.createDiv({ cls: 'bos-peer-acts' });
		checkButton(acts, r.seek, view);
		if (r[2]) link(acts, 'открыть', r[2]);
	}
}

function drawGift(body, rows, view) {
	const head = rows.find((r) => r.media && r.media.hero);
	if (!head) { drawRows(body, rows, view); return; }
	const wrap = body.createDiv({ cls: 'bos-gift' });
	picture(wrap, head.media.hero, head[1], 'bos-gift-pic', view);
	const side = wrap.createDiv({ cls: 'bos-gift-side' });
	side.createDiv({ text: head[1], cls: 'bos-gift-title' });
	drawRows(side, rows.filter((r) => r !== head), view);
	if (head[2]) link(side, 'открыть страницу подарка', head[2]);
}

// accounts of a person or a wallet: a face for the profile, names as chips, the rest as a table
function drawPeople(body, rows, view) {
	const face = rows.find((r) => r.media && r.media.avatar !== undefined);
	if (face) {
		const card = body.createDiv({ cls: 'bos-profile' });
		picture(card, face.media.avatar, face.media.title || face[1], 'is-round is-large', view);
		const t = card.createDiv();
		t.createDiv({ text: face.media.title || face[1], cls: 'bos-profile-name' });
		if (face.media.about) t.createDiv({ text: face.media.about, cls: 'bos-muted' });
	}
	const names = rows.filter((r) => r[0] === 'Аккаунт Telegram' && r.seek);
	if (names.length) {
		body.createDiv({ text: names.length > 1 ? 'Имена Telegram: ' + names.length : 'Имя Telegram', cls: 'bos-sub' });
		const grid = body.createDiv({ cls: 'bos-handles' });
		for (const r of names) {
			const chip = grid.createDiv({ cls: 'bos-handle' });
			const how = r[1].split(' · ').slice(1).join(' · ');
			const open = chip.createEl('button', { text: r.seek, cls: 'bos-handle-name', attr: { title: (how ? how + '. ' : '') + 'Проверить этот ник' } });
			open.addEventListener('click', () => view.lookup(r.seek));
			if (r[2]) link(chip, 't.me', r[2]);
		}
		const how = [...new Set(names.map((r) => r[1].split(' · ').slice(1).join(' · ')).filter(Boolean))];
		if (how.length) body.createDiv({ text: 'Откуда известны: ' + how.join('; '), cls: 'bos-muted bos-foot' });
	}
	const rest = rows.filter((r) => r !== face && !names.includes(r));
	if (rest.length) drawRows(body, rest, view);
}

// the picture that stands for the whole result: in the header and, if asked, on the board
function pictureOf(rows) {
	for (const r of rows) if (r.media && (r.media.hero || r.media.avatar)) return safeImage(r.media.hero || r.media.avatar);
	// a wallet has no face of its own: the first gift on it stands in
	for (const r of rows) if (r.media && r.media.kind === 'gift' && safeImage(r.media.img)) return safeImage(r.media.img);
	return '';
}
async function pictureData(url) {
	const src = safeImage(url);
	if (!src) return null;
	const r = await requestUrl({ url: src, throw: false });
	const type = String((r.headers && (r.headers['content-type'] || r.headers['Content-Type'])) || '').split(';')[0].trim().toLowerCase();
	if (r.status !== 200 || !/^image\/(png|jpeg|webp|gif)$/.test(type) || !r.arrayBuffer || r.arrayBuffer.byteLength > 1100000) return null;
	const bytes = new Uint8Array(r.arrayBuffer);
	let text = ''; for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
	return 'data:' + type + ';base64,' + btoa(text);
}

// ---------------------------------------------------------------- what in a text can be looked up
const FINDABLE = new Set(['domain', 'ip', 'email', 'crypto', 'tx', 'gift', 'phone', 'user']);
function targetsIn(text) {
	const out = new Map();
	const add = (raw) => {
		const s = raw.replace(/^[.:!?*_~#>-]+|[.:!?*_~]+$/g, '');
		if (!s) return;
		const f = detect(s);
		if (!FINDABLE.has(f.type) || (f.type === 'user' && s[0] !== '@') || (f.type === 'ip' && isLocalIp(f.value))) return;
		// "т.д." and the like are not sites
		if (f.type === 'domain' && !/\.([a-z]{2,24}|xn--[a-z0-9-]+)$/i.test(f.value)) return;
		const shown = f.type === 'user' ? '@' + f.value : f.type === 'gift' ? 't.me/nft/' + f.value : f.value;
		if (!out.has(shown)) out.set(shown, { type: f.type, value: shown });
	};
	const source = String(text || '').slice(0, 20000);
	for (const m of source.match(/\+\d[\d ()-]{7,18}\d/g) || []) add(m);
	for (const word of source.split(/[\s,;()<>[\]{}"'`|«»]+/)) { if (out.size >= 15) break; if (word.length > 2 && word[0] !== '+') add(word); }
	return [...out.values()].slice(0, 15);
}

// ---------------------------------------------------------------- the tab
const KINDS = {
	domain: { label: 'Сайт или домен', icon: 'lucide-globe', example: 'example.com', what: 'DNS, почта, поддомены, порты, защита, аудит' },
	ip: { label: 'IP-адрес', icon: 'lucide-network', example: '1.1.1.1', what: 'Место, порты, уязвимости, чёрные списки, Tor' },
	email: { label: 'Email', icon: 'lucide-mail', example: 'name@example.com', what: 'Почтовый домен, утечки, Gravatar, GitHub' },
	user: { label: 'Ник', icon: 'lucide-at-sign', example: '@octocat', what: 'Учётные записи, профиль GitHub, ключи' },
	phone: { label: 'Телефон', icon: 'lucide-phone', example: '+7 900 000-00-00', what: 'Страна, тип номера, ссылки для проверки' },
	crypto: { label: 'Кошелёк', icon: 'lucide-wallet', example: 'UQ…, 0x…, bc1…, имя.ton', what: 'TON, Bitcoin, Ethereum, Tron: остаток, связи, операции, подарки' },
	tx: { label: 'Операция', icon: 'lucide-arrow-left-right', example: 'хэш из 64 знаков', what: 'Кто, кому, сколько и когда' },
	gift: { label: 'Подарок Telegram', icon: 'lucide-gift', example: 't.me/nft/PlushPepe-1', what: 'Владелец, модель, фон, символ' },
	text: { label: 'Текст', icon: 'lucide-text-search', example: 'любые слова', what: 'Запросы для поисковиков' },
	photo: { label: 'Фото', icon: 'lucide-image', example: 'JPEG-файл', what: 'Камера, дата, координаты. Без отправки' },
};

const icon = (parent, name, cls) => { const el = parent.createSpan({ cls: 'bos-icon' + (cls ? ' ' + cls : '') }); setIcon(el, name); return el; };
async function copy(text, what) {
	try { await navigator.clipboard.writeText(text); new Notice((what || 'Значение') + ': скопировано', 1500); } catch (e) { new Notice('Не удалось скопировать'); }
}
function button(parent, name, text, cls) {
	const b = parent.createEl('button', { cls: 'bos-btn' + (cls ? ' ' + cls : '') });
	if (name) icon(b, name);
	if (text) b.createSpan({ text });
	return b;
}
function tool(parent, name, label, run) {
	const b = button(parent, name, '', 'is-tool');
	b.setAttribute('aria-label', label);
	b.addEventListener('click', run);
	return b;
}
function value(parent, text, cls) {
	const v = parent.createEl('button', { text, cls: 'bos-val' + (cls ? ' ' + cls : '') });
	v.setAttribute('title', 'Скопировать');
	v.addEventListener('click', () => copy(text));
	return v;
}
function link(parent, text, url, cls) {
	const a = parent.createEl('a', { text, href: url, cls: cls || 'bos-link' });
	a.addEventListener('click', (e) => { e.preventDefault(); if (safeLink(url)) window.open(url, '_blank'); });
	return a;
}
// a found value that can itself be looked up
function pivotOf(text, subject) {
	const s = String(text).trim().replace(/\.$/, ''), f = detect(s);
	if (f.type === 'gift') return f.value !== subject ? 't.me/nft/' + f.value : '';
	if (f.type === 'user' && s[0] === '@') return f.value !== subject ? s : '';
	return ['domain', 'ip', 'email', 'crypto', 'tx'].includes(f.type) && f.value !== subject && !(f.type === 'ip' && isLocalIp(f.value)) ? f.value : '';
}
const rowsText = (rows) => rows.map((r) => r[0] + ': ' + r[1] + (r[2] && r[1] !== STATE.no ? ' ' + r[2] : '')).join('\n');

// how each kind of result is drawn; the rows themselves are the same ones the note and the cards are made of
function drawRows(body, rows, view) {
	const table = body.createDiv({ cls: 'bos-table' });
	let last = null;
	for (const r of rows) {
		const [name, text, url, level] = r;
		const line = table.createDiv({ cls: 'bos-row' + (name === last ? ' is-more' : '') + (level ? ' is-' + level : '') });
		line.createDiv({ text: name === last ? '' : name, cls: 'bos-k' });
		const cell = line.createDiv({ cls: 'bos-cell' });
		const left = cell.createDiv({ cls: 'bos-cell-value' });
		if (level) left.createSpan({ cls: 'bos-dot', attr: { 'aria-label': LEVEL_WORD[level] } });
		value(left, text);
		const side = cell.createDiv({ cls: 'bos-cell-side' });
		// what the row is about may be a part of its text: a counterparty, an operation
		const next = pivotOf((r.peer && r.peer.address) || r.seek || (url && /^https:\/\/t\.me\/nft\//.test(url) ? url : text), view.subject) || pivotOf(name, view.subject);
		if (next) tool(side, 'lucide-scan-search', 'Проверить ' + next, () => view.lookup(next));
		if (url) link(side, 'открыть', url);
		last = name;
	}
}
// checks read best with the problems on top
function drawChecks(body, rows, view) {
	const weight = { bad: 0, warn: 1, ok: 2 };
	drawRows(body, rows.map((r, i) => [r, i]).sort((a, b) => (weight[a[0][3]] === undefined ? 3 : weight[a[0][3]]) - (weight[b[0][3]] === undefined ? 3 : weight[b[0][3]]) || a[1] - b[1]).map((p) => p[0]), view);
}
function drawAccounts(body, rows) {
	const there = rows.filter((r) => r[1] === STATE.yes), no = rows.filter((r) => r[1] === STATE.no), unsure = rows.filter((r) => r[1] !== STATE.yes && r[1] !== STATE.no);
	const grid = body.createDiv({ cls: 'bos-grid' });
	for (const [name, state, url] of there.concat(unsure)) {
		const card = link(grid, '', url, 'bos-acc ' + (state === STATE.yes ? 'is-yes' : 'is-unknown'));
		card.createSpan({ cls: 'bos-dot' });
		const t = card.createDiv({ cls: 'bos-acc-text' });
		t.createDiv({ text: name, cls: 'bos-acc-name' }); t.createDiv({ text: state === STATE.yes ? url.replace(/^https:\/\//, '') : state + ': проверьте по ссылке', cls: 'bos-acc-sub' });
		icon(card, 'lucide-arrow-up-right', 'bos-acc-go');
	}
	if (no.length) {
		const line = body.createDiv({ cls: 'bos-absent' });
		line.createSpan({ text: 'Нет на:', cls: 'bos-muted' });
		for (const r of no) line.createSpan({ text: r[0], cls: 'bos-chip' });
	}
	body.createDiv({ text: 'Одинаковый ник ещё не значит, что это один и тот же человек.', cls: 'bos-muted bos-foot' });
}
function drawNames(body, rows, view) {
	const names = rows.filter((r) => r[0] === 'Имя'), notes = rows.filter((r) => r[0] !== 'Имя');
	let filter = null;
	if (names.length > 12) filter = body.createEl('input', { type: 'text', cls: 'bos-filter', attr: { placeholder: 'Фильтр по ' + names.length + ' именам', spellcheck: 'false', 'aria-label': 'Фильтр по именам' } });
	const list = body.createDiv({ cls: 'bos-names' });
	const cells = names.map(([, text]) => {
		const cell = list.createDiv({ cls: 'bos-name-cell' });
		value(cell, text);
		tool(cell, 'lucide-scan-search', 'Проверить ' + text, () => view.lookup(text));
		return cell;
	});
	for (const n of notes) body.createDiv({ text: n[0] + ': ' + n[1], cls: 'bos-muted bos-foot' });
	if (filter) filter.addEventListener('input', () => { const q = filter.value.trim().toLowerCase(); cells.forEach((c, i) => { c.style.display = !q || names[i][1].includes(q) ? '' : 'none'; }); });
}
const DRAW = { checks: drawChecks, accounts: drawAccounts, names: drawNames, peers: drawPeers, stats: drawStats, gallery: drawGallery, tokens: drawTokens, timeline: drawTimeline, gift: drawGift, people: drawPeople };

class OsintView extends ItemView {
	constructor(leaf, plugin) { super(leaf); this.plugin = plugin; }
	getViewType() { return VIEW; }
	getDisplayText() { return 'OSINT'; }
	getIcon() { return 'lucide-radar'; }

	async onOpen() {
		this.run = 0; this.subject = ''; this.sections = new Map(); this.recent = []; this.trail = []; this.allowed = new Set();
		const el = this.contentEl; el.empty(); el.addClass('bos');
		this.scroll = el.createDiv({ cls: 'bos-scroll' });
		const page = this.scroll.createDiv({ cls: 'bos-page' });
		const top = page.createDiv({ cls: 'bos-top' });
		const box = top.createDiv({ cls: 'bos-search' });
		icon(box, 'lucide-search', 'bos-lens');
		this.input = box.createEl('input', { type: 'text', attr: { placeholder: 'Сайт, IP, email, @ник, +телефон, кошелёк или текст', spellcheck: 'false', 'aria-label': 'Что искать' } });
		this.kind = box.createSpan({ cls: 'bos-kind' });
		this.go = button(box, '', 'Найти', 'mod-cta');
		this.picker = top.createEl('input', { type: 'file', attr: { accept: 'image/jpeg' } });
		this.picker.hide();
		tool(top, 'lucide-image', 'Метаданные фото', () => this.picker.click());
		tool(top, 'lucide-settings', 'Настройки и ключи', () => this.plugin.openSettings());
		this.out = page.createDiv({ cls: 'bos-out' });
		this.input.addEventListener('input', () => this.showKind());
		this.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') this.search(); });
		this.go.addEventListener('click', () => this.search());
		this.picker.addEventListener('change', () => { const f = this.picker.files[0]; this.picker.value = ''; if (f) this.photo(f); });
		el.addEventListener('dragover', (e) => { e.preventDefault(); e.stopPropagation(); });
		el.addEventListener('drop', (e) => { e.preventDefault(); e.stopPropagation(); const f = e.dataTransfer && e.dataTransfer.files[0]; if (f) this.photo(f); });
		this.scroll.addEventListener('scroll', () => {
			if (this.spy) return;
			this.spy = requestAnimationFrame(() => {
				this.spy = 0;
				const line = this.scroll.getBoundingClientRect().top + 90;
				let here = null;
				for (const c of this.cardList || []) if (c.el.getBoundingClientRect().top <= line) here = c;
				for (const c of this.cardList || []) c.jump.toggleClass('is-here', c === here);
			});
		}, { passive: true });
		this.home();
	}

	async onClose() { this.run++; }

	showKind() {
		const { type } = detect(this.input.value);
		this.kind.setText(type === 'empty' ? '' : KINDS[type].label);
	}

	// the first screen: what can be typed here, and what was looked up since the tab was opened (kept nowhere)
	home() {
		this.run++; this.trail = []; this.current = ''; this.out.empty();
		const quick = this.out.createDiv({ cls: 'bos-quick' });
		button(quick, 'lucide-clipboard-paste', 'Взять из буфера и найти').addEventListener('click', async () => {
			let text = ''; try { text = (await navigator.clipboard.readText()).trim(); } catch (e) { /* no access */ }
			if (!text || text.length > 300 || /\n/.test(text)) { new Notice('В буфере нет одной строки, которую можно проверить'); return; }
			this.lookup(text);
		});
		for (const [title, keys] of [['Блокчейн и Telegram', ['crypto', 'gift', 'tx']], ['Люди и контакты', ['user', 'email', 'phone']], ['Сайты и сети', ['domain', 'ip']], ['Прочее', ['text', 'photo']]]) {
			const group = this.out.createDiv({ cls: 'bos-group' });
			group.createDiv({ text: title, cls: 'bos-group-title' });
			const tiles = group.createDiv({ cls: 'bos-tiles' });
			for (const key of keys) {
				const k = KINDS[key], t = tiles.createEl('button', { cls: 'bos-tile is-' + key });
				icon(t, k.icon);
				const words = t.createDiv({ cls: 'bos-tile-words' });
				words.createDiv({ text: k.label, cls: 'bos-tile-name' });
				words.createDiv({ text: k.what, cls: 'bos-muted' });
				words.createDiv({ text: k.example, cls: 'bos-example' });
				t.addEventListener('click', () => {
					if (key === 'photo') { this.picker.click(); return; }
					this.input.setAttribute('placeholder', 'Например: ' + k.example);
					this.input.focus();
				});
			}
		}
		if (this.recent.length) {
			const line = this.out.createDiv({ cls: 'bos-absent' });
			line.createSpan({ text: 'Недавние:', cls: 'bos-muted' });
			for (const v of this.recent) line.createEl('button', { text: v, cls: 'bos-chip is-link' }).addEventListener('click', () => this.lookup(v));
		}
	}

	// following something that was found keeps the card it all started from
	lookup(text) { this.input.value = text; this.search(false, true); }
	back() {
		const prev = this.trail.pop();
		if (prev === undefined) { this.input.value = ''; this.showKind(); this.home(); return; }
		this.input.value = prev; this.search(true, true);
	}

	start(subject, type) {
		this.run++; this.subject = subject; this.type = type; this.sections = new Map(); this.total = 0; this.done = 0; this.onlyIssues = false; this.cardList = []; this.picture = ''; this.back2board = null;
		this.ctx = { keys: this.plugin.data.keys };
		this.out.empty(); this.scroll.scrollTop = 0;
		const head = this.out.createDiv({ cls: 'bos-subject' });
		tool(head, 'lucide-arrow-left', 'Назад', () => this.back());
		this.face = head.createDiv({ cls: 'bos-subject-face' });
		icon(this.face, KINDS[type].icon, 'bos-subject-icon');
		const t = head.createDiv({ cls: 'bos-subject-text' });
		value(t, subject, 'bos-name');
		this.state = t.createDiv({ cls: 'bos-muted' });
		const acts = head.createDiv({ cls: 'bos-acts' });
		this.quick = button(acts, 'lucide-corner-down-right', 'Туда же');
		this.quick.addEventListener('click', () => this.saveSame());
		this.save = button(acts, 'lucide-save', 'Сохранить…', 'mod-cta');
		this.save.disabled = true; this.quick.disabled = true;
		this.save.addEventListener('click', () => this.saveDialog());
		this.showQuick();
		this.showOrigin();
		const split = this.out.createDiv({ cls: 'bos-split' });
		const bar = split.createDiv({ cls: 'bos-bar' });
		this.issues = bar.createEl('button', { cls: 'bos-chip is-link bos-issues' });
		this.issues.hide();
		this.issues.addEventListener('click', () => { this.onlyIssues = !this.onlyIssues; this.applyIssues(); });
		this.tabs = bar.createDiv({ cls: 'bos-jump' });
		const tools = bar.createDiv({ cls: 'bos-bar-tools' });
		const foldAll = button(tools, 'lucide-chevrons-down-up', 'Свернуть всё');
		foldAll.addEventListener('click', () => {
			const fold = this.cardList.some((c) => !c.el.classList.contains('is-folded'));
			for (const c of this.cardList) { c.el.classList.toggle('is-folded', fold); const f = c.el.querySelector('.bos-fold'); if (f) f.setAttribute('aria-expanded', String(!fold)); }
			foldAll.querySelector('span:last-child').setText(fold ? 'Развернуть всё' : 'Свернуть всё');
		});
		this.cards = split.createDiv({ cls: 'bos-cards' });
		this.progress();
		return this.run;
	}

	showQuick() {
		const last = this.plugin.data.last;
		const ok = !!(last && last.target && this.app.vault.getAbstractFileByPath(last.target));
		if (ok) { this.quick.show(); this.quick.setAttribute('aria-label', 'Сразу сохранить всё: ' + destLabel(last)); this.quick.setAttribute('title', destLabel(last)); } else this.quick.hide();
	}

	async graph(rows) {
		const when = new Date().toLocaleString('ru-RU');
		await ensureFolder(this.app, 'OSINT');
		const path = await freePath(this.app, 'OSINT', fileName('Связи ' + this.subject.slice(0, 20)), 'board');
		await this.app.vault.create(path, '{}');
		await window.__bsBoard.append(path, graphCards(this.subject, rows, when), {});
	}

	// opened from a card on a board: the result can go back to it in one press
	showOrigin() {
		const o = this.origin;
		if (!o || !boardsReady() || !this.app.vault.getAbstractFileByPath(o.path)) return;
		const line = this.out.createDiv({ cls: 'bos-origin' });
		icon(line, 'lucide-layout-dashboard');
		line.createSpan({ text: 'Из карточки на доске «' + o.path.replace(/\.board$/, '').split('/').pop() + '»' });
		this.back2board = button(line, 'lucide-corner-up-left', 'Вернуть результат к карточке', 'mod-cta');
		this.back2board.disabled = true;
		this.back2board.addEventListener('click', async () => {
			const d = this.data();
			if (!d.sections.length) return;
			this.back2board.disabled = true;
			try { await deliver(this.app, { to: 'board', target: o.path, attachTo: o.id, open: true, folder: '', single: false }, d); } catch (e) { new Notice('Не добавлено: ' + e.message, 6000); }
			this.back2board.disabled = false;
		});
		tool(line, 'lucide-x', 'Забыть эту карточку', () => { this.origin = null; line.remove(); this.back2board = null; });
	}

	data(sections) {
		const list = sections || [...this.sections.values()].filter((s) => s.ready);
		return { subject: this.subject, kind: KINDS[this.type].label, sections: list, picture: this.picture || '' };
	}
	saveDialog(sections) { const d = this.data(sections); if (d.sections.length) new SaveModal(this.plugin, d, () => this.showQuick()).open(); }
	async saveSame(sections) {
		const last = this.plugin.data.last, d = this.data(sections);
		if (!last || !d.sections.length) return;
		try { const path = await deliver(this.app, Object.assign({}, last, { open: false, back: this.leaf }), d); savedNotice(this.app, path); } catch (e) { new Notice('Не сохранено: ' + e.message, 6000); }
	}

	progress() {
		const list = [...this.sections.values()], failed = list.filter((d) => d.error).length;
		this.state.setText(KINDS[this.type].label + (!this.total ? '' : this.done < this.total ? ' · получено ' + this.done + ' из ' + this.total : failed ? ' · готово, не ответили: ' + failed : ' · готово'));
		const flat = list.flatMap((d) => d.rows), bad = flat.filter((r) => r[3] === 'bad').length, warn = flat.filter((r) => r[3] === 'warn').length;
		if (bad + warn) {
			this.issues.show(); this.issues.empty();
			if (bad) { this.issues.createSpan({ cls: 'bos-dot is-bad' }); this.issues.createSpan({ text: 'проблем: ' + bad }); }
			if (warn) { this.issues.createSpan({ cls: 'bos-dot is-warn' }); this.issues.createSpan({ text: 'замечаний: ' + warn }); }
		}
		this.applyIssues();
	}
	// "only what needs attention": every other row and every quiet card step aside
	applyIssues() {
		this.out.toggleClass('only-issues', !!this.onlyIssues);
		this.issues.toggleClass('is-on', !!this.onlyIssues);
		for (const c of this.cardList) c.el.toggleClass('is-quiet', !(c.data && c.data.rows.some((r) => r[3] === 'bad' || r[3] === 'warn')));
	}

	card(title, source, before) {
		const el = this.cards.createDiv({ cls: 'bos-card' });
		if (before) this.cards.insertBefore(el, before);
		const head = el.createDiv({ cls: 'bos-head' });
		const fold = head.createEl('button', { cls: 'bos-fold', attr: { 'aria-label': 'Свернуть или развернуть', 'aria-expanded': 'true' } });
		icon(fold, 'lucide-chevron-down', 'bos-chevron');
		fold.createSpan({ text: title, cls: 'bos-title' });
		fold.addEventListener('click', () => fold.setAttribute('aria-expanded', String(!el.classList.toggle('is-folded'))));
		const count = head.createSpan({ cls: 'bos-count' });
		head.createSpan({ text: source, cls: 'bos-src' });
		const tools = head.createDiv({ cls: 'bos-tools' });
		const body = el.createDiv({ cls: 'bos-body' });
		const jump = this.tabs.createEl('button', { cls: 'bos-chip is-link' });
		jump.createSpan({ cls: 'bos-dot' }); jump.createSpan({ text: title });
		jump.addEventListener('click', () => { el.classList.remove('is-folded'); el.scrollIntoView({ behavior: 'smooth', block: 'start' }); });
		const c = { el, count, tools, body, jump, data: null };
		this.cardList.push(c);
		return c;
	}

	// one block of results; `job` returns rows
	async section(run, title, source, job, draw, before) {
		const card = this.card(title, source, before), data = { title, source, rows: [], error: '', ready: false };
		card.data = data;
		this.sections.set(title, data);
		this.total++;
		this.progress();
		const load = async () => {
			card.body.empty(); card.tools.empty(); card.count.setText('');
			card.jump.className = 'bos-chip is-link is-wait';
			const wait = card.body.createDiv({ cls: 'bos-wait', attr: { role: 'status', 'aria-label': 'Загружается' } });
			for (let i = 0; i < 3; i++) wait.createDiv();
			data.error = ''; data.rows = []; data.ready = false;
			let rows = [], error = '';
			try { rows = await job(); } catch (e) { error = e.message || String(e); }
			if (run !== this.run) return false;
			data.rows = rows; data.error = error; data.ready = true;
			card.body.empty();
			const worst = rows.some((r) => r[3] === 'bad') ? 'is-bad' : rows.some((r) => r[3] === 'warn') ? 'is-warn' : rows.length ? 'is-good' : 'is-none';
			card.jump.className = 'bos-chip is-link ' + (error ? 'is-bad' : worst);
			if (error) {
				const line = card.body.createDiv({ cls: 'bos-fail' });
				line.createSpan({ text: 'Не получено: ' + error, cls: 'bos-err' });
				button(line, 'lucide-rotate-cw', 'Повторить').addEventListener('click', async () => { this.done--; if (await load()) { this.done++; this.progress(); } });
			} else if (!rows.length) { card.body.createDiv({ text: 'Ничего не найдено.', cls: 'bos-muted' }); card.el.classList.add('is-empty'); }
			else {
				const found = draw === 'accounts' ? rows.filter((r) => r[1] === STATE.yes).length : draw === 'names' ? rows.filter((r) => r[0] === 'Имя').length : rows.length;
				card.count.setText(String(found));
				tool(card.tools, 'lucide-copy', 'Скопировать всё', () => copy(rowsText(rows), title));
				(DRAW[draw] || drawRows)(card.body, rows, this);
				if (!this.picture && this.plugin.data.images !== false) this.showFace(pictureOf(rows));
			}
			tool(card.tools, 'lucide-save', 'Сохранить только этот раздел', () => this.saveDialog([data]));
			this.save.disabled = false; this.quick.disabled = false;
			if (this.back2board) this.back2board.disabled = false;
			return true;
		};
		if (await load()) { this.done++; this.progress(); }
	}

	showFace(url) {
		if (!url) return;
		this.picture = url;
		this.face.empty();
		picture(this.face, url, this.subject, 'bos-face', this);
	}

	runCheck(run, c, v, before) { return this.section(run, c.title, c.source, () => c.run(v, this.ctx), c.draw, before); }

	// the two groups that touch the checked site wait for a button
	gate(run, v) {
		const el = this.cards.createDiv({ cls: 'bos-gate' });
		const visit = el.createDiv({ cls: 'bos-gate-box' });
		visit.createDiv({ text: 'Проверка самого сайта', cls: 'bos-title' });
		visit.createDiv({ text: 'Обычный заход, как из браузера: ответ, защитные заголовки, сертификат, robots.txt и security.txt. Сайт увидит ваш IP.', cls: 'bos-muted' });
		const a = button(visit, 'lucide-activity', 'Проверить сайт');
		a.addEventListener('click', () => { a.disabled = true; for (const c of CHECKS.visit) this.runCheck(run, c, v, el); });
		const audit = el.createDiv({ cls: 'bos-gate-box' });
		audit.createDiv({ text: 'Аудит безопасности', cls: 'bos-title' });
		audit.createDiv({ text: 'Открытые служебные файлы, ключи в JavaScript, CORS, методы и перехват поддоменов. Это десятки запросов, они видны в журналах сайта.', cls: 'bos-muted' });
		const label = audit.createEl('label', { cls: 'bos-check' }), ok = label.createEl('input', { type: 'checkbox' });
		label.createSpan({ text: 'Это мой сайт, или у меня есть разрешение владельца на проверку ' + v });
		const b = button(audit, 'lucide-shield-check', 'Запустить аудит');
		ok.checked = this.allowed.has(v); b.disabled = !ok.checked;
		ok.addEventListener('change', () => { if (ok.checked) this.allowed.add(v); else this.allowed.delete(v); b.disabled = !ok.checked; });
		b.addEventListener('click', () => { if (!ok.checked) return; b.disabled = true; ok.disabled = true; for (const c of CHECKS.audit) this.runCheck(run, c, v, el); });
	}

	queryCard(text, type) {
		const card = this.card('Поисковые запросы', 'открываются в браузере');
		card.jump.className = 'bos-chip is-link is-none';
		for (const [name, q] of queries(text, type)) {
			const line = card.body.createDiv({ cls: 'bos-query' });
			const left = line.createDiv({ cls: 'bos-query-text' });
			left.createDiv({ text: name }); value(left, q, 'bos-q');
			const right = line.createDiv({ cls: 'bos-engines' });
			for (const [label, base] of ENGINES) link(right, label, base + enc(q), 'bos-chip is-link');
		}
	}

	search(goingBack, following) {
		const raw = this.input.value.trim(), found = detect(raw), type = found.type, v = found.value;
		if (type === 'empty') return;
		// a new search typed by hand has nothing to do with that card any more
		if (!following) this.origin = null;
		if (!goingBack && this.current && this.current !== raw) this.trail.push(this.current);
		this.current = raw;
		this.recent = [raw, ...this.recent.filter((x) => x !== raw)].slice(0, 10);
		this.showKind();
		const run = this.start(v, type);
		if (type === 'ip' && isLocalIp(v)) { this.cards.createDiv({ text: 'Это адрес локальной сети: в открытых реестрах о нём ничего нет, никуда он не отправлен.', cls: 'bos-card bos-note' }); return; }
		for (const c of checksFor(type, v)) this.runCheck(run, c, v);
		if (type === 'domain') this.gate(run, v);
		if (type !== 'tx' && type !== 'gift') this.queryCard(v, type);
	}

	async photo(file) {
		this.trail = []; this.current = '';
		const run = this.start(file.name, 'photo');
		await this.section(run, 'Метаданные фото', 'файл читается на этом компьютере', async () => exif(await file.arrayBuffer()));
	}
}

// ---------------------------------------------------------------- for scripts: routes of Basalt's local API
const apiFail = (status, message) => Object.assign(new Error(message), { status });
const plainSections = (list) => list.map((s) => ({ title: s.title, source: s.source, error: s.error || undefined, rows: s.rows.map(([name, value, link, level]) => ({ name, value, link, level })) }));
const checkList = () => [
	...Object.keys(CHECKS).flatMap((k) => CHECKS[k].map((c) => ({ kind: k === 'visit' || k === 'audit' ? 'domain' : k, group: k === 'visit' || k === 'audit' ? k : 'default', id: c.id, title: c.title, source: c.source }))),
	...allWalletChecks().flatMap(([coin, list]) => list.map((c) => ({ kind: 'crypto', group: coin, id: c.id, title: c.title, source: c.source }))),
];

// the same rules as in the tab: the site is visited only when asked, and the audit needs the permission named for this very domain
function chosenChecks(kind, v, ask) {
	if (ask.audit && kind !== 'domain') throw apiFail(400, 'аудит бывает только у сайта');
	if (ask.audit && String(ask.permission || '').toLowerCase() !== v) throw apiFail(403, 'аудит только своего сайта или с разрешения владельца: передайте permission: "' + v + '"');
	let list = [...checksFor(kind, v)];
	if (kind === 'domain' && ask.visit) list = list.concat(CHECKS.visit);
	if (ask.audit) list = list.concat(CHECKS.audit);
	if (ask.only) {
		const want = new Set([].concat(ask.only).map(String)), unknown = [...want].filter((id) => !list.some((c) => c.id === id));
		if (unknown.length) throw apiFail(400, 'нет такого раздела для этого запроса: ' + unknown.join(', '));
		list = list.filter((c) => want.has(c.id));
	}
	return list;
}

async function apiSearch(plugin, ask) {
	const { type, value } = detect(ask && ask.query);
	if (type === 'empty') throw apiFail(400, 'query is required');
	if (type === 'ip' && isLocalIp(value)) throw apiFail(400, 'это адрес локальной сети, он никуда не отправляется');
	const ctx = { keys: plugin.data.keys };
	const sections = await pool(chosenChecks(type, value, ask), 6, async (c) => {
		try { return { title: c.title, source: c.source, rows: await c.run(value, ctx), error: '' }; } catch (e) { return { title: c.title, source: c.source, rows: [], error: e.message || String(e) }; }
	});
	const out = { query: value, kind: KINDS[type].label, sections: plainSections(sections) };
	if (ask.save) {
		const d = ask.save;
		if (d.to !== 'note' && d.to !== 'board') throw apiFail(400, 'save.to is note or board');
		const dest = { to: d.to, folder: d.folder === undefined ? 'OSINT' : String(d.folder), target: String(d.target || ''), name: String(d.name || ''), single: !!d.single, attach: false, open: !!d.open };
		if (dest.target && (!(dest.to === 'board' ? /\.board$/i : /\.md$/i).test(dest.target) || folderPath(dest.target) !== dest.target)) throw apiFail(400, 'save.target is a note or a board inside the vault');
		out.saved = await deliver(plugin.app, dest, { subject: value, kind: KINDS[type].label, sections });
	}
	return out;
}

function registerApi(plugin) {
	const api = window.__bsExtApi;
	if (!api) return;
	plugin.register(api.register(VIEW, 'checks', { description: 'OSINT: what can be looked up', run: () => checkList() }));
	plugin.register(api.register(VIEW, 'search', { description: 'OSINT: look up {query, visit, audit, permission, only, save}', run: (body) => apiSearch(plugin, body) }));
}

// ---------------------------------------------------------------- the extension
class OsintPlugin extends Plugin {
	async onload() {
		const saved = (await this.loadData()) || {};
		this.data = { keys: Object.assign({}, saved.keys), last: saved.last || null, images: saved.images !== false };
		Object.assign(KEYS, this.data.keys);
		this.registerView(VIEW, (leaf) => new OsintView(leaf, this));
		registerApi(this);
		// "check in OSINT" on a selected board card that holds something to look up
		if (window.__bsBoardActions) this.register(window.__bsBoardActions.register(VIEW, {
			id: 'check', title: 'Проверить в OSINT', icon: 'lucide-radar',
			when: (texts) => texts.length <= 20 && targetsIn(texts.join('\n')).length > 0,
			run: (at) => this.checkCard(at),
		}));
		this.addRibbonIcon('lucide-radar', 'OSINT', () => this.open());
		this.addCommand({ id: 'open', name: 'Открыть', callback: () => this.open() });
		this.addCommand({ id: 'selection', name: 'Проверить выделенный текст', editorCallback: (editor) => this.check(editor.getSelection()) });
		// right click on a selected address in a note
		this.registerEvent(this.app.workspace.on('editor-menu', (menu, editor) => {
			const text = editor.getSelection().trim();
			if (!text || text.length > 200 || /\n/.test(text)) return;
			menu.addItem((i) => i.setTitle('Проверить в OSINT').setIcon('lucide-radar').onClick(() => this.check(text)));
		}));
	}

	// the button "Настройки" next to the extension opens this
	openSettings() { new KeysModal(this).open(); }

	async saveKeys(values) {
		this.data.keys = {};
		for (const [id] of KEY_FIELDS) { delete KEYS[id]; if (values[id]) this.data.keys[id] = values[id]; }
		Object.assign(KEYS, this.data.keys);
		await this.saveData(this.data);
	}

	// only where and how the last result was saved: never what was searched for
	async remember(d) {
		this.data.last = { to: d.to, folder: d.folder, target: d.target, single: d.single, attach: d.attach, open: d.open };
		await this.saveData(this.data);
	}

	async open() {
		let leaf = this.app.workspace.getLeavesOfType(VIEW)[0];
		if (!leaf) { leaf = this.app.workspace.getLeaf('tab'); await leaf.setViewState({ type: VIEW, active: true }); }
		await this.app.workspace.revealLeaf(leaf);
		return leaf.view;
	}

	// one address in the card is looked up at once, several are offered in a menu
	checkCard({ path, ids, texts, event }) {
		const found = targetsIn(texts.join('\n'));
		const go = (value) => this.check(value, ids.length === 1 ? { path, id: ids[0] } : null);
		if (found.length === 1) { go(found[0].value); return; }
		const menu = new Menu();
		for (const t of found) menu.addItem((i) => i.setTitle(KINDS[t.type].label + ': ' + short(t.value)).setIcon(KINDS[t.type].icon).onClick(() => go(t.value)));
		menu.showAtMouseEvent(event);
	}

	// the text is put into the search line and looked up
	async check(text, origin) {
		const s = String(text || '').trim();
		if (!s) { new Notice('Сначала выделите то, что нужно проверить'); return; }
		const view = await this.open();
		if (view && view.lookup) { view.origin = origin || null; view.lookup(s); }
	}
}

module.exports = OsintPlugin;
module.exports.core = { detect, coinOf, isLocalIp, reverseName, rdapRows, under, subdomains, queries, exif, report, boardCards, checkSite, SITES, CHECKS, mailVerdict, protection, certRows, secretsIn, ownScripts, listing, phoneRows, keyRows, isDisposable, folderPath, fileName, fetchRaw, PATHS, safeLink, safeImage, targetsIn, ownerOf, telegramPage, walletNames, chosenChecks, checkList, checksFor, tonFriendly, units, tally, utxoFlows, tonMoves, nftRows, giftPage, giftSlug, graphCards, lookalikes, servicesIn, keyFor, KEYS, BY_HAND };
