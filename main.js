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
const LEVEL_WORD = { warn: 'внимание', bad: 'проблема' };

// everything that came from outside goes into code spans: a record must not turn into a link, an image or markup
const code = (s) => '`' + (String(s).replace(/[`\r\n|]+/g, ' ').slice(0, 600) || ' ') + '`';
const safeLink = (u) => (typeof u === 'string' && /^https:\/\/[^\s<>`"]+$/.test(u) ? u : '');

function sectionMarkdown(s, heading) {
	const out = [heading + ' ' + s.title, '', 'Источник: ' + s.source, ''];
	if (s.error) out.push('Не получено: ' + code(s.error));
	else if (!s.rows.length) out.push('Ничего не найдено.');
	else for (const [name, value, link, level] of s.rows) out.push('- ' + (LEVEL_WORD[level] ? '[' + LEVEL_WORD[level] + '] ' : '') + name + ': ' + code(value) + (safeLink(link) && value !== STATE.no ? ' — <' + link + '>' : ''));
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
// while a case is being collected every answer is kept as it came
let RAW = null;
async function get(url, headers) {
	let timer;
	const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('нет ответа за 25 секунд')), 25000); });
	try {
		const r = await Promise.race([requestUrl({ url, throw: false, headers: Object.assign({ Accept: 'application/json', 'User-Agent': 'Basalt-OSINT' }, keyFor(url), headers) }), late]);
		const text = String(r.text || '');
		if (RAW) RAW.push({ url, at: new Date().toISOString(), status: r.status, text });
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

// DNS brute-force: common subdomain names checked against real DNS records
const DNS_BRUTE_NAMES = [
	'www', 'mail', 'smtp', 'pop', 'pop3', 'imap', 'webmail', 'mx', 'mx1', 'mx2',
	'ftp', 'sftp', 'ssh', 'vpn', 'remote', 'gateway', 'proxy', 'ns', 'ns1', 'ns2',
	'api', 'api2', 'api3', 'dev', 'test', 'staging', 'uat', 'qa', 'demo', 'preview',
	'beta', 'alpha', 'lab', 'old', 'new', 'v2', 'app', 'apps', 'mobile', 'static',
	'cdn', 'media', 'img', 'images', 'assets', 'files', 'uploads', 'download',
	'admin', 'cpanel', 'whm', 'plesk', 'wp', 'blog', 'forum', 'shop', 'store',
	'help', 'support', 'docs', 'wiki', 'status', 'monitor', 'grafana', 'kibana',
	'git', 'gitlab', 'jenkins', 'ci', 'registry', 'docker', 'k8s', 'cloud',
	'db', 'database', 'mysql', 'postgres', 'redis', 'elastic', 'search',
	'm', 'secure', 'login', 'auth', 'sso', 'id', 'connect',
];
async function dnsBruteRows(domain) {
	const found = await pool(DNS_BRUTE_NAMES, 12, async (sub) => {
		const full = sub + '.' + domain;
		try {
			const ips = await dns(full, 'A');
			if (ips.length) return row(full, ips[0] + (ips.length > 1 ? ' ещё +' + (ips.length - 1) : ''), 'https://' + full + '/');
			const cname = await dns(full, 'CNAME');
			if (cname.length) return row(full, '→ ' + cname[0].replace(/\.$/, ''), 'https://' + full + '/');
		} catch (e) { /* not found */ }
		return null;
	});
	const rows = found.filter(Boolean);
	if (!rows.length) return [row('DNS-перебор', 'из ' + DNS_BRUTE_NAMES.length + ' частых имён ничего не найдено', '', 'ok')];
	rows.unshift(row('Найдено поддоменов', String(rows.length) + ' из ' + DNS_BRUTE_NAMES.length + ' частых имён'));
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
	const found = await pool(list, 8, async (name) => { try { const ips = await dns(name, 'A'); return ips.length ? row(name, 'зарегистрирован и отвечает: ' + ips.slice(0, 2).join(', ')) : null; } catch (e) { failed++; return null; } });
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
	['Angular', /ng-version=|angular[\\/]core/i], ['Svelte', /svelte\/internal|__svelte/i], ['Ember.js', /ember[-.\d]*(\.min)?\.js/i], ['Laravel', /laravel_session|laravel_token/i], ['Django', /csrfmiddlewaretoken|djdt-|__debug__/i], ['Ruby on Rails', /rails\/ujs|action_cable|data-remote="true"/i],
	['FastAPI', /fastapi|redoc\//i], ['ASP.NET', /aspnetcore|__viewstate|asp\.net_sessionid/i], ['Ghost', /ghost\.io|@tryghost/i],
	['jQuery', /jquery[-.\d]*(\.min)?\.js/i], ['Bootstrap', /bootstrap[-.\d]*(\.min)?\.(js|css)/i], ['Tailwind CSS', /tailwind(\.min)?\.css|tw-/i],
	['Google Analytics', /googletagmanager\.com|google-analytics\.com/i], ['Яндекс Метрика', /mc\.yandex\.ru\/metrika/i], ['Cloudflare Turnstile', /challenges\.cloudflare\.com/i], ['reCAPTCHA', /google\.com\/recaptcha/i], ['hCaptcha', /hcaptcha\.com\/1\/api\.js/i],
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

// ---------------------------------------------------------------- WAF / CDN detection (from public response signals only)
const WAF_SIGNS = [
	['Cloudflare', (h, _b) => !!(h['cf-ray'] || h['cf-cache-status'] || (h['server'] || '').toLowerCase() === 'cloudflare')],
	['Akamai', (h, _b) => !!(h['x-akamai-transformed'] || h['akamai-grn'] || /akamai/i.test(h['server'] || '') || /akamai/i.test(h['via'] || ''))],
	['Imperva / Incapsula', (h, _b) => !!(h['x-incap-ses-0'] || h['x-iinfo'] || /incap_ses|visid_incap/i.test(JSON.stringify(h['set-cookie'] || '')))],
	['Sucuri', (h, _b) => !!(h['x-sucuri-id'] || h['x-sucuri-cache'])],
	['AWS CloudFront', (h, _b) => !!(h['x-amz-cf-id'] || /cloudfront/i.test(h['server'] || '') || /cloudfront/i.test(h['via'] || ''))],
	['F5 BIG-IP', (h, _b) => !!(/bigipserver|BIG-IP/i.test(JSON.stringify(h['set-cookie'] || '')) || /BIG-IP/i.test(h['server'] || ''))],
	['Barracuda', (h, _b) => !!(h['barra_counter_session'] || /barracuda/i.test(h['server'] || ''))],
	['ModSecurity', (_h, b) => /mod.?security|NAXSI_FMT/i.test(b)],
	['Fortinet FortiWeb', (h, _b) => !!(h['x-fw-hash'] || h['x-fw-type'] || /fortigate|fortiweb/i.test(h['server'] || ''))],
	['Wordfence', (_h, b) => /generated by wordfence/i.test(b)],
	['Qrator', (h, _b) => !!(h['x-qrator-request-id'])],
	['DDoS-Guard', (h, _b) => /ddos-?guard/i.test(h['server'] || '')],
	['Wallarm', (h, _b) => !!(h['x-wallarm-node'] || h['x-wallarm-request-id'])],
	['Nginx Ingress WAF', (h, _b) => !!(h['x-kong-request-id'] || (h['server'] || '').startsWith('kong'))],
];
async function wafRows(ctx, domain) {
	const r = await frontPage(ctx, domain);
	let found = WAF_SIGNS.filter(([, chk]) => chk(r.headers, r.body)).map(([n]) => n);
	if (!found.length) {
		try {
			const probe = await fetchRaw('https://' + domain + '/__waf_probe__' + Math.random().toString(36).slice(2), { limit: 65536, timeout: 10000 });
			found = WAF_SIGNS.filter(([, chk]) => chk(probe.headers, probe.body)).map(([n]) => n);
		} catch (e) { /* probe failed */ }
	}
	if (!found.length) return [row('WAF/CDN', 'признаков защиты не обнаружено — не означает, что её нет', '', 'ok')];
	return [row('WAF/CDN', found.join(', '), '', 'warn')];
}

// ---------------------------------------------------------------- page crawler: emails, phones, socials from the front page
const CRAWL_EMAIL_RE = /\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{2,255}\.[a-zA-Z]{2,24}\b/g;
const CRAWL_SOCIAL = [
	['ВКонтакте', 'vk.com'], ['Telegram', 't.me'], ['Instagram', 'instagram.com'],
	['YouTube', 'youtube.com'], ['Facebook', 'facebook.com'], ['Twitter/X', 'twitter.com'],
	['Twitter/X', 'x.com'], ['TikTok', 'tiktok.com'], ['OK.ru', 'ok.ru'],
	['LinkedIn', 'linkedin.com'], ['GitHub', 'github.com'], ['Boosty', 'boosty.to'],
];
async function crawlRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const html = front.body;
	const rows = [];
	// emails from mailto: links and text
	const emails = new Set();
	for (const m of html.matchAll(/href\s*=\s*["']mailto:([^"'?]+)/gi)) emails.add(m[1].trim().toLowerCase());
	for (const e of (html.match(CRAWL_EMAIL_RE) || [])) { const low = e.toLowerCase(); if (!/\.(png|jpg|gif|svg|css|js|woff|ico)$/i.test(low)) emails.add(low); }
	for (const e of [...emails].slice(0, 15)) rows.push(row('Email', e, 'mailto:' + e));
	// phone: tel: links
	for (const m of html.matchAll(/href\s*=\s*["']tel:([^"']+)/gi)) rows.push(row('Телефон', m[1].trim(), 'tel:' + m[1].trim()));
	// social media links
	const seenSocial = new Set();
	for (const m of html.matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			for (const [name, host] of CRAWL_SOCIAL) {
				if (!seenSocial.has(host) && (u.hostname === host || u.hostname.endsWith('.' + host))) {
					seenSocial.add(host);
					rows.push(row(name, u.pathname.replace(/^\//, '') || u.hostname, u.href));
				}
			}
		} catch (e) { /* not a URL */ }
	}
	// link counts
	const internal = new Set(), external = new Set();
	for (const m of html.matchAll(/href\s*=\s*["']([^"'#?]+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			if (!['http:', 'https:'].includes(u.protocol)) continue;
			if (u.hostname === domain || u.hostname.endsWith('.' + domain)) internal.add(u.pathname);
			else if (!seenSocial.has(u.hostname)) external.add(u.hostname);
		} catch (e) { /* not a URL */ }
	}
	rows.push(row('Внутренних ссылок', String(internal.size)));
	for (const h of [...external].slice(0, 12)) rows.push(row('Внешний ресурс', h, 'https://' + h + '/'));
	if (!rows.length) rows.push(row('Краулер', 'на главной странице ничего не найдено'));
	return rows;
}

// ---------------------------------------------------------------- deep crawler: follow internal links up to 2 levels, harvest everything
async function deepCrawlRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const emails = new Set(), phones = new Set(), forms = [], interestingPaths = new Set(), socials = new Set();

	function harvest(html, pageUrl) {
		for (const m of html.matchAll(/href\s*=\s*["']mailto:([^"'?]+)/gi)) emails.add(m[1].trim().toLowerCase());
		for (const e of (html.match(CRAWL_EMAIL_RE) || [])) { const low = e.toLowerCase(); if (!/\.(png|jpg|gif|svg|css|js|woff|ico)$/i.test(low)) emails.add(low); }
		for (const m of html.matchAll(/href\s*=\s*["']tel:([^"']+)/gi)) phones.add(m[1].trim());
		for (const m of html.matchAll(/\+7[\s()\-—–]*\d{3}[\s()\-—–]*\d{3}[\s()\-—–]*\d{2}[\s()\-—–]*\d{2}|\b8[\s()\-—–]*\d{3}[\s()\-—–]*\d{7}/g)) phones.add(m[0].replace(/\s+/g, ' ').trim());
		for (const m of html.matchAll(/<form[^>]*(?:action\s*=\s*["']([^"']+)["'])?[^>]*>/gi)) {
			const action = (m[1] || pageUrl).trim();
			const hasPass = /<input[^>]*type\s*=\s*["']password["']/i.test(html);
			const method = (/method\s*=\s*["'](post|get)/i.exec(m[0]) || ['', 'GET'])[1].toUpperCase();
			forms.push({ url: action, method, hasPass });
		}
		for (const [name, host] of CRAWL_SOCIAL) {
			for (const m of html.matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
				try { const u = new URL(m[1], pageUrl); if (u.hostname === host || u.hostname.endsWith('.' + host)) { socials.add(name + ': ' + u.href); break; } } catch (e) { /* not a URL */ }
			}
		}
	}

	harvest(front.body, baseUrl);

	// collect internal links and crawl up to 20 more pages
	const toVisit = new Set(), visited = new Set([baseUrl]);
	for (const m of front.body.matchAll(/href\s*=\s*["']([^"'#?]+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			if (['http:', 'https:'].includes(u.protocol) && (u.hostname === domain || u.hostname.endsWith('.' + domain))) {
				const norm = u.origin + u.pathname;
				if (!visited.has(norm)) toVisit.add(norm);
				const p = u.pathname.toLowerCase();
				if (/admin|login|register|signup|dashboard|control|panel|manage|wp-admin|phpmyadmin/i.test(p)) interestingPaths.add(norm);
			}
		} catch (e) { /* not a URL */ }
	}
	const batch = [...toVisit].slice(0, 20);
	await pool(batch, 4, async (url) => {
		if (visited.has(url)) return;
		visited.add(url);
		try {
			const r = await fetchRaw(url, { limit: 524288, timeout: 12000 });
			if (r.status === 200 && /text\/html/i.test(r.headers['content-type'] || '')) harvest(r.body, url);
		} catch (e) { /* skip */ }
	});

	const rows = [];
	rows.push(row('Страниц просмотрено', String(visited.size)));
	for (const e of [...emails].slice(0, 20)) rows.push(row('Email', e, 'mailto:' + e));
	for (const p of [...phones].slice(0, 15)) rows.push(row('Телефон', p));
	for (const s of [...socials].slice(0, 20)) { const [name, url] = s.split(': '); rows.push(row(name, url, url)); }
	for (const p of [...interestingPaths].slice(0, 15)) rows.push(row('Интересная страница', p.replace(/^https?:\/\/[^/]+/, ''), p, 'warn'));
	const withPass = forms.filter((f) => f.hasPass);
	for (const f of withPass.slice(0, 10)) rows.push(row('Форма с паролем', f.method + ' ' + (f.url.replace(/^https?:\/\/[^/]+/, '') || '/'), f.url, 'warn'));
	const noPass = forms.filter((f) => !f.hasPass);
	rows.push(row('Форм всего', String(forms.length) + ' (с паролем: ' + withPass.length + ', без: ' + noPass.length + ')'));
	if (!rows.length) rows.push(row('Краулер', 'ничего не найдено'));
	return rows;
}

// ---------------------------------------------------------------- SQL injection and XSS probes (audit group, only with permission)
const SQL_ERRORS = /SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|Microsoft.*ODBC.*Driver|Unclosed quotation mark|SQLSTATE|sqlite3\.OperationalError|You have an error in your SQL|Division by zero|Incorrect syntax near|near ".*": syntax error|Warning.*mysql_|warning.*pg_query|JDBC|JdbcSQLException/i;
const XSS_MARKER = '__xss_bos__';
async function sqlXssRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const rows = [];

	// collect URL params from links on the front page
	const paramUrls = new Set();
	for (const m of front.body.matchAll(/href\s*=\s*["']([^"']+\?[^"']+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			if (u.hostname === domain || u.hostname.endsWith('.' + domain)) paramUrls.add(u);
		} catch (e) { /* not a URL */ }
	}
	// also try common param patterns on the base URL
	const probeBase = new URL(baseUrl);
	for (const param of ['id', 'page', 'q', 'search', 'cat', 'article']) {
		const u = new URL(baseUrl);
		u.searchParams.set(param, 'probe');
		paramUrls.add(u);
	}

	const sqlFound = [], xssFound = [];
	await pool([...paramUrls].slice(0, 25), 4, async (u) => {
		// SQL probe: replace each param value with a quote
		for (const [k] of u.searchParams) {
			try {
				const probeUrl = new URL(u.toString());
				probeUrl.searchParams.set(k, "'");
				const r = await fetchRaw(probeUrl.toString(), { limit: 131072, timeout: 10000 });
				if (r.status < 500 && SQL_ERRORS.test(r.body)) sqlFound.push(probeUrl.pathname + '?' + k + '=\'');
			} catch (e) { /* skip */ }
			try {
				const probeUrl2 = new URL(u.toString());
				probeUrl2.searchParams.set(k, XSS_MARKER);
				const r2 = await fetchRaw(probeUrl2.toString(), { limit: 131072, timeout: 10000 });
				if (r2.status < 500 && r2.body.includes(XSS_MARKER) && /<[^>]*__xss_bos__/i.test(r2.body)) xssFound.push(probeUrl2.pathname + '?' + k + '=<...>');
			} catch (e) { /* skip */ }
		}
	});

	// collect forms and probe them
	const formMatches = [...front.body.matchAll(/<form[^>]*>([\s\S]{0,4096}?)<\/form>/gi)];
	for (const fm of formMatches.slice(0, 8)) {
		const actionM = /action\s*=\s*["']([^"']+)["']/i.exec(fm[0]);
		const action = actionM ? new URL(actionM[1], baseUrl).toString() : baseUrl;
		const inputs = [...fm[1].matchAll(/name\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
		if (!inputs.length) continue;
		try {
			const qs = inputs.map((n) => enc(n) + '=' + enc("'")).join('&');
			const r = await fetchRaw(action + '?' + qs, { limit: 131072, timeout: 10000 });
			if (r.status < 500 && SQL_ERRORS.test(r.body)) sqlFound.push('form ' + new URL(action).pathname + ' → ' + inputs[0]);
		} catch (e) { /* skip */ }
	}

	if (sqlFound.length) for (const f of sqlFound.slice(0, 10)) rows.push(row('SQL-ошибка в ответе', f, '', 'bad'));
	else rows.push(row('SQL-инъекция', 'в проверенных параметрах SQL-ошибок не обнаружено', '', 'ok'));
	if (xssFound.length) for (const f of xssFound.slice(0, 10)) rows.push(row('XSS: маркер отразился', f, '', 'bad'));
	else rows.push(row('XSS-отражение', 'в проверенных параметрах маркер не отразился', '', 'ok'));
	rows.push(row('Проверено URL', String([...paramUrls].length) + ', форм: ' + formMatches.length));
	return rows;
}

// ---------------------------------------------------------------- directory listing probe
const DIR_PATHS = ['/uploads/', '/images/', '/img/', '/files/', '/backup/', '/logs/', '/tmp/', '/temp/', '/old/', '/data/', '/export/', '/archive/', '/static/', '/assets/', '/media/'];
async function dirListRows(ctx, domain) {
	const found = await pool(DIR_PATHS, 6, async (path) => {
		try {
			const r = await fetchRaw('https://' + domain + path, { limit: 65536, timeout: 8000 });
			if (r.status === 200 && /<a href="[^"]*\.[a-z0-9]{1,8}"/i.test(r.body) && /Index of|directory listing|Parent Directory/i.test(r.body)) return row(path, 'листинг открыт: видны все файлы папки', 'https://' + domain + path, 'bad');
		} catch (e) { /* skip */ }
		return null;
	});
	const rows = found.filter(Boolean);
	if (!rows.length) return [row('Листинг папок', 'из ' + DIR_PATHS.length + ' частых папок открытых не найдено', '', 'ok')];
	return rows;
}

// ---------------------------------------------------------------- audit: only for your own site or with the owner's permission
// A finding is the fact that a file is reachable. What is in it is looked at only to tell a real file from a
// "not found" page; it is not shown and not kept.
const PATHS = [
	// config and secrets
	['/.env', (b) => /^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(b), 'файл настроек с паролями и ключами'],
	['/.env.local', (b) => /[A-Z_]{3,}=/.test(b), 'локальный файл настроек'],
	['/.env.backup', (b) => /[A-Z_]{3,}=/.test(b), 'резервная копия файла настроек'],
	['/.env.production', (b) => /[A-Z_]{3,}=/.test(b), 'настройки для продакшна'],
	// version control
	['/.git/HEAD', (b) => /^ref: refs\//.test(b), 'папка .git: можно скачать исходный код и историю'],
	['/.git/config', (b) => /^\[core\]/m.test(b), 'настройки репозитория'],
	['/.svn/wc.db', (b) => b.startsWith('SQLite format 3'), 'служебная база Subversion'],
	['/.hg/store/00changelog.i', (b) => b.length > 0, 'репозиторий Mercurial'],
	// system files
	['/.DS_Store', (b) => b.slice(4, 8) === 'Bud1', 'список файлов папки с macOS'],
	['/.htpasswd', (b) => /^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\})/m.test(b), 'файл с хэшами паролей'],
	['/.htaccess', (b) => /^\s*(Options|RewriteEngine|AuthType|Require)\s/im.test(b), 'конфигурация Apache (может содержать правила или пароли)'],
	// CMS
	['/wp-config.php.bak', (b) => /DB_PASSWORD/.test(b), 'копия настроек WordPress'],
	['/wp-config.php~', (b) => /DB_PASSWORD/.test(b), 'временная копия настроек WordPress'],
	['/config.php.bak', (b) => /<\?php/.test(b), 'копия настроек PHP'],
	['/configuration.php.bak', (b) => /JConfig/.test(b), 'резервная копия настроек Joomla'],
	// databases / backups
	['/backup.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/dump.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/database.sql', (b) => /(CREATE TABLE|INSERT INTO)/i.test(b), 'дамп базы данных'],
	['/backup.zip', (b) => b.startsWith('PK\u0003\u0004'), 'архив с резервной копией'],
	['/backup.tar.gz', (b) => b.startsWith('\u001f\u008b'), 'архив с резервной копией'],
	['/site.sql', (b) => /(CREATE TABLE|INSERT INTO)/i.test(b), 'дамп базы данных'],
	// PHP diagnostics
	['/phpinfo.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'страница phpinfo с настройками сервера'],
	['/info.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'страница phpinfo с настройками сервера'],
	['/test.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'тестовая страница PHP'],
	// server diagnostics
	['/server-status', (b) => /Apache Server Status/i.test(b), 'статус сервера Apache'],
	['/server-info', (b) => /Apache Server Information/i.test(b), 'информация о сервере Apache'],
	['/nginx-status', (b) => /Active connections:/i.test(b), 'статистика Nginx'],
	// Spring Boot Actuator
	['/actuator/env', (b) => /"propertySources"/.test(b), 'настройки приложения Spring'],
	['/actuator/health', (b) => /"status"\s*:\s*"(UP|DOWN)"/.test(b), 'служебная проверка Spring'],
	['/actuator/mappings', (b) => /"dispatcherServlets"/.test(b), 'маршруты Spring MVC'],
	['/actuator/logfile', (b) => /\d{4}-\d{2}-\d{2}/.test(b), 'лог-файл Spring'],
	// API docs
	['/swagger.json', (b) => /"(swagger|openapi)"\s*:/.test(b), 'описание API'],
	['/openapi.json', (b) => /"openapi"\s*:/.test(b), 'описание API'],
	['/swagger-ui.html', (b) => /swagger/i.test(b), 'страница Swagger UI'],
	['/api/swagger.json', (b) => /"(swagger|openapi)"\s*:/.test(b), 'описание API'],
	['/graphql', (b) => /"data"/.test(b) || /"errors"/.test(b), 'GraphQL-эндпоинт (возможно открытый)'],
	// CI/CD and infra
	['/.gitlab-ci.yml', (b) => /stages:|script:/i.test(b), 'конфигурация CI/CD GitLab'],
	['/Jenkinsfile', (b) => /pipeline|agent|stages/i.test(b), 'конфигурация Jenkins'],
	['/.travis.yml', (b) => /language:|script:/i.test(b), 'конфигурация Travis CI'],
	['/docker-compose.yml', (b) => /services:|version:/i.test(b), 'конфигурация Docker Compose'],
	['/Dockerfile', (b) => /FROM |RUN |COPY /i.test(b), 'Dockerfile с инструкциями сборки'],
	// log files
	['/error.log', (b) => /\[(error|warn|notice)\]/i.test(b) || /PHP (Fatal|Warning|Notice)/i.test(b), 'лог ошибок сервера'],
	['/access.log', (b) => /"GET |"POST /i.test(b), 'лог доступа'],
	['/debug.log', (b) => /\d{4}-\d{2}-\d{2}/.test(b), 'отладочный лог'],
	// admin panels
	['/phpmyadmin/', (b) => /phpMyAdmin|phpmyadmin/i.test(b), 'phpMyAdmin — интерфейс управления базой данных'],
	['/pma/', (b) => /phpMyAdmin|phpmyadmin/i.test(b), 'phpMyAdmin — интерфейс управления базой данных'],
	['/adminer.php', (b) => /Adminer/i.test(b), 'Adminer — интерфейс управления базой данных'],
	['/admin/', (b) => /<form|login|password/i.test(b), 'страница администрирования'],
];
const MINOR = /health|swagger|openapi|DS_Store|Jenkinsfile|travis|graphql|Dockerfile|docker-compose|access\.log|debug\.log|info\.php|test\.php|adminer|pma\//;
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

// ---------------------------------------------------------------- kali-style active checks (audit group, needs permission)
// TCP connect port scanner — checks whether a port accepts connections, nothing more
const COMMON_PORTS = [
	[21, 'FTP'], [22, 'SSH'], [23, 'Telnet'], [25, 'SMTP'], [53, 'DNS'],
	[80, 'HTTP'], [81, 'HTTP-alt'], [110, 'POP3'], [143, 'IMAP'], [443, 'HTTPS'],
	[445, 'SMB'], [587, 'SMTP-TLS'], [993, 'IMAPS'], [995, 'POP3S'],
	[1433, 'MSSQL'], [1521, 'Oracle'], [2375, 'Docker API'], [2376, 'Docker TLS'],
	[3000, 'Grafana/Node'], [3306, 'MySQL'], [3389, 'RDP'], [4444, 'Metasploit'],
	[5000, 'Flask/UPnP'], [5432, 'PostgreSQL'], [5601, 'Kibana'],
	[6379, 'Redis'], [7474, 'Neo4j'], [8080, 'HTTP-alt'], [8443, 'HTTPS-alt'],
	[8888, 'Jupyter'], [9000, 'SonarQube/PHP-FPM'], [9090, 'Prometheus'],
	[9200, 'Elasticsearch'], [9300, 'Elasticsearch cluster'], [27017, 'MongoDB'],
	[27018, 'MongoDB'], [50070, 'Hadoop NameNode'], [50000, 'Jenkins agent'],
];
function tcpConnect(host, port, timeoutMs) {
	return new Promise((resolve) => {
		const net = node('net');
		const sock = net.createConnection({ host, port, family: 4 });
		const timer = setTimeout(() => { sock.destroy(); resolve(false); }, timeoutMs);
		sock.once('connect', () => { clearTimeout(timer); sock.destroy(); resolve(true); });
		sock.once('error', () => { clearTimeout(timer); resolve(false); });
	});
}
async function portScanRows(domain) {
	const ips = await (async () => {
		try { return (await dns(domain, 'A')).filter((ip) => !isLocalIp(ip)).slice(0, 2); } catch (e) { return []; }
	})();
	if (!ips.length) throw new Error('не удалось получить IP-адрес домена');
	const ip = ips[0];
	const open = await pool(COMMON_PORTS, 10, async ([port, label]) => {
		const ok = await tcpConnect(ip, port, 2500);
		return ok ? row(label, 'порт ' + port + ' открыт', '', [2375, 2376, 23, 4444].includes(port) ? 'bad' : 'warn') : null;
	});
	const found = open.filter(Boolean);
	const rows = [row('Сканировался адрес', ip + ' (только TCP-коннект, не глубокий анализ)')];
	if (!found.length) rows.push(row('Открытых портов не найдено', 'из ' + COMMON_PORTS.length + ' проверенных', '', 'ok'));
	return [...rows, ...found];
}

// ---------------------------------------------------------------- Nuclei-style vulnerability templates
// Each template: [id, title, probe_path, check(status, body, headers), severity, description]
// All checks are based on publicly known, documented misconfigurations — nothing exploitative is sent.
const NUCLEI = [
	// exposed service UIs
	['grafana-login', 'Grafana', '/login', (s, b) => s === 200 && /grafana|<title>Grafana/i.test(b), 'warn', 'открытый интерфейс Grafana — проверьте, нужна ли авторизация'],
	['kibana-ui', 'Kibana', '/app/home', (s, b) => s === 200 && /kibana/i.test(b), 'warn', 'интерфейс Kibana доступен'],
	['jenkins-ui', 'Jenkins', '/login', (s, b) => s === 200 && /<title>Jenkins/i.test(b), 'warn', 'интерфейс Jenkins доступен'],
	['jupyter-nb', 'Jupyter Notebook', '/tree', (s, b) => s === 200 && /jupyter|ipython/i.test(b), 'bad', 'Jupyter Notebook без авторизации — выполнение произвольного кода'],
	['prometheus-metrics', 'Prometheus /metrics', '/metrics', (s, b) => s === 200 && /# HELP |# TYPE /m.test(b), 'warn', 'открытая страница метрик Prometheus: внутренние данные о сервисах'],
	['redis-commander', 'Redis Commander', '/redis', (s, b) => s === 200 && /redis commander/i.test(b), 'bad', 'Redis Commander без авторизации'],
	['mongo-express', 'Mongo Express', '/db', (s, b) => s === 200 && /mongo express/i.test(b), 'bad', 'Mongo Express без авторизации'],
	['h2-console', 'H2 Console', '/h2-console', (s, b) => s === 200 && /H2 Console/i.test(b), 'bad', 'H2 Console — прямой доступ к базе данных'],
	['jboss-console', 'JBoss Admin Console', '/jmx-console', (s, b) => s === 200 && /JMX MBean View/i.test(b), 'bad', 'JBoss JMX Console — выполнение произвольного кода'],
	['sonarqube', 'SonarQube', '/sessions/new', (s, b) => s === 200 && /SonarQube/i.test(b), 'warn', 'SonarQube доступен'],
	['druid-console', 'Apache Druid', '/unified-console.html', (s, b) => s === 200 && /druid/i.test(b), 'warn', 'Apache Druid консоль'],
	['django-debug', 'Django Debug Page', '/debug', (s, b) => s === 200 && /Django Framework Debugger/i.test(b), 'bad', 'Django в режиме DEBUG — видна вся конфигурация'],
	['spring-trace', 'Spring Boot /trace', '/trace', (s, b) => s === 200 && /"timestamp"/.test(b) && /"method"/.test(b), 'warn', 'полный лог запросов Spring Boot'],
	['spring-beans', 'Spring Boot /beans', '/beans', (s, b) => s === 200 && /"bean"/.test(b) && /"scope"/.test(b), 'warn', 'граф бинов Spring'],
	['spring-dump', 'Spring Boot /dump', '/dump', (s, b) => s === 200 && /"threadName"/.test(b), 'warn', 'дамп потоков Spring'],
	['laravel-debug', 'Laravel Debug', '/_ignition/health-check', (s, b) => s === 200 && /can_execute_commands/.test(b), 'bad', 'Laravel Ignition — возможно CVE-2021-3129'],
	['rails-info', 'Rails /rails/info', '/rails/info/properties', (s, b) => s === 200 && /Rails.root/.test(b), 'bad', 'Rails свойства приложения видны'],
	['webpack-jsonp', 'Webpack bundle', '/webpack-stats.json', (s, b) => s === 200 && /"chunks"/.test(b), 'warn', 'статистика сборки Webpack — видна структура проекта'],
	['docker-api', 'Docker API', '/v1.24/info', (s, b) => s === 200 && /"DockerRootDir"/.test(b), 'bad', 'Docker API открыт без авторизации'],
	['kubernetes-api', 'Kubernetes API', '/api/v1/namespaces', (s, b) => s === 200 && /"apiVersion"/.test(b), 'bad', 'Kubernetes API без авторизации'],
	['consul-ui', 'Consul UI', '/v1/agent/self', (s, b) => s === 200 && /"Config"/.test(b) && /"NodeName"/.test(b), 'bad', 'HashiCorp Consul без авторизации'],
	['vault-ui', 'Vault UI', '/v1/sys/health', (s, b) => s === 200 && /"initialized"/.test(b), 'warn', 'HashiCorp Vault health endpoint открыт'],
	['airflow-ui', 'Apache Airflow', '/health', (s, b) => s === 200 && /"scheduler"/.test(b) && /"status"/.test(b), 'warn', 'Apache Airflow health endpoint'],
	['git-inforefs', '.git/info/refs', '/.git/info/refs?service=git-upload-pack', (s, b) => s === 200 && /# service=git-upload-pack/.test(b), 'bad', 'открытый git-репозиторий: клонируется командой git clone'],
	['aws-metadata', 'AWS metadata', '/latest/meta-data/', (s, b) => s === 200 && /ami-id|instance-type|local-ipv4/.test(b), 'bad', 'AWS metadata endpoint доступен — SSRF или неверная привязка'],
	// CVE-specific paths
	['cve-2021-41773', 'CVE-2021-41773 Apache', '/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd', (s, b) => s === 200 && /root:x:0:/.test(b), 'bad', 'Path Traversal в Apache 2.4.49 (CVE-2021-41773)'],
	['cve-2021-26084', 'CVE-2021-26084 Confluence', '/setup/setupadministrator.action', (s, b) => s === 200 && /Confluence/.test(b), 'bad', 'Confluence OGNL injection setup page'],
	['cve-2022-22965', 'Spring4Shell', '/actuator', (s, b, h) => s === 200 && /"_links"/.test(b) && /spring/i.test(h['x-application-context'] || h['server'] || ''), 'warn', 'Spring Boot Actuator открыт — возможно Spring4Shell (CVE-2022-22965)'],
	['log4shell-indicator', 'Log4Shell indicator', '/login', (s, b, h) => /\$\{jndi:/i.test(Object.values(h).join(' ')), 'bad', 'сервер отражает JNDI в заголовках — возможно CVE-2021-44228'],
];
async function nucleiRows(ctx, domain) {
	const results = await pool(NUCLEI, 6, async ([id, name, path, check, severity, desc]) => {
		try {
			const r = await fetchRaw('https://' + domain + path, { limit: 131072, timeout: 10000 });
			if (check(r.status, r.body, r.headers)) return row(name, desc, 'https://' + domain + path, severity);
		} catch (e) { /* skip */ }
		return null;
	});
	const found = results.filter(Boolean);
	if (!found.length) return [row('Nuclei-шаблоны', 'из ' + NUCLEI.length + ' проверок — ничего не сработало', '', 'ok')];
	return found;
}

// ---------------------------------------------------------------- JS endpoint and secret extractor (passive, just reads JS)
const API_PATH_RE = /["'`](\/(?:api|v\d|graphql|rest|rpc|internal|private|admin|auth|oauth)[/\w.\-?=%&]{1,120})["'`]/g;
const INTERNAL_URL_RE = /["'`](https?:\/\/(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)[^"'`\s]{3,100})["'`]/g;
async function jsEndpointsRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const scripts = ownScripts(front.body, baseUrl, domain).slice(0, 30);
	const paths = new Set(), internal = new Set(), allSecrets = [];
	// also scan front page inline scripts
	for (const m of front.body.matchAll(/<script[^>]*>([\s\S]{0,50000}?)<\/script>/gi)) {
		for (const p of (m[1].match(API_PATH_RE) || [])) paths.add(p.slice(1, -1));
		for (const u of (m[1].match(INTERNAL_URL_RE) || [])) internal.add(u.slice(1, -1));
		for (const s of secretsIn(m[1])) allSecrets.push(Object.assign(s, { where: 'inline' }));
	}
	let read = 0;
	await pool(scripts, 5, async (url) => {
		try {
			const r = await follow(url, { limit: 2 * 1048576, timeout: 20000 });
			if (r.status !== 200) return;
			read++;
			for (const p of (r.body.match(API_PATH_RE) || [])) paths.add(p.slice(1, -1));
			for (const u of (r.body.match(INTERNAL_URL_RE) || [])) internal.add(u.slice(1, -1));
			for (const s of secretsIn(r.body)) allSecrets.push(Object.assign(s, { where: new URL(url).pathname.split('/').pop() }));
		} catch (e) { /* skip */ }
	});
	const rows = [];
	rows.push(row('Скриптов прочитано', String(read) + ' из ' + scripts.length));
	for (const p of [...paths].slice(0, 40)) rows.push(row('API-путь', p, 'https://' + domain + p));
	for (const u of [...internal].slice(0, 15)) rows.push(row('Внутренний адрес', u, '', 'warn'));
	for (const s of allSecrets.slice(0, 20)) rows.push(row(s.name, s.shown + ' в ' + s.where, '', s.level));
	if (!rows.length || (rows.length === 1 && paths.size === 0)) rows.push(row('Эндпоинты', 'API-путей в скриптах не найдено'));
	return rows;
}

// ---------------------------------------------------------------- CVE from server banner
const BANNER_CVES = [
	[/nginx\/1\.([0-9]|1[0-6])\./i, 'warn', 'nginx < 1.17 — проверьте актуальность (CVE-2019-9511, CVE-2019-9513 и другие)', 'https://nginx.org/en/security_advisories.html'],
	[/nginx\/1\.1[01]\./i, 'bad', 'nginx 1.10–1.11 — критически устарел, множество CVE', 'https://nginx.org/en/security_advisories.html'],
	[/Apache\/2\.4\.4[0-8]\b/i, 'warn', 'Apache 2.4.40–2.4.48 — CVE-2021-40438 (SSRF через mod_proxy)', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-40438'],
	[/Apache\/2\.4\.49\b/i, 'bad', 'Apache 2.4.49 — CVE-2021-41773 (Path Traversal, активно эксплуатируется)', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-41773'],
	[/Apache\/2\.4\.50\b/i, 'bad', 'Apache 2.4.50 — CVE-2021-42013 (Path Traversal, обход фикса)', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-42013'],
	[/Apache\/2\.[0-3]\./i, 'bad', 'Apache 2.0–2.3 — снят с поддержки, множество CVE', 'https://httpd.apache.org/security/vulnerabilities_24.html'],
	[/Microsoft-IIS\/[1-9]\./i, 'warn', 'IIS — версия в заголовке, рекомендуется скрыть', 'https://support.microsoft.com/'],
	[/PHP\/[1-6]\.|PHP\/7\.[0-3]\./i, 'bad', 'PHP < 7.4 — снят с поддержки, множество CVE', 'https://www.php.net/supported-versions.php'],
	[/PHP\/7\.4\./i, 'warn', 'PHP 7.4 — снят с поддержки с 28.11.2022', 'https://www.php.net/supported-versions.php'],
	[/OpenSSL\/1\.0\./i, 'bad', 'OpenSSL 1.0.x — снят с поддержки, Heartbleed и другие CVE', 'https://www.openssl.org/news/vulnerabilities.html'],
	[/OpenSSL\/1\.1\.0/i, 'warn', 'OpenSSL 1.1.0 — снят с поддержки с 11.09.2019', 'https://www.openssl.org/'],
	[/Tomcat\/[1-8]\./i, 'warn', 'Apache Tomcat — версия видна в заголовке, рекомендуется скрыть; проверьте актуальность', 'https://tomcat.apache.org/security.html'],
	[/JBoss/i, 'bad', 'JBoss — версия видна, исторически множество RCE-уязвимостей', 'https://access.redhat.com/security/cve/'],
	[/WebLogic/i, 'warn', 'Oracle WebLogic — версия видна; регулярные критические CVE', 'https://www.oracle.com/security-alerts/'],
];
async function cveBannerRows(ctx, domain) {
	const r = await frontPage(ctx, domain);
	const srv = header(r, 'server') + ' ' + header(r, 'x-powered-by') + ' ' + header(r, 'x-aspnet-version');
	const rows = [];
	for (const [re, level, msg, link] of BANNER_CVES) if (re.test(srv)) rows.push(row('Версия в баннере', msg, link, level));
	if (!rows.length && srv.trim()) rows.push(row('Баннер сервера', srv.trim() + ' — CVE не найдены в базе', '', 'ok'));
	else if (!srv.trim()) rows.push(row('Баннер сервера', 'заголовок server не раскрывает версию', '', 'ok'));
	return rows;
}

// ---------------------------------------------------------------- open redirect probe
const REDIRECT_PARAMS = ['url', 'next', 'redirect', 'redirect_to', 'redirect_url', 'return', 'return_to', 'returnUrl', 'goto', 'target', 'destination', 'link', 'redir', 'location', 'continue', 'forward', 'out', 'go'];
const REDIRECT_TARGET = 'https://redirect-probe.invalid/osint-check';
async function openRedirectRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const found = [];
	await pool(REDIRECT_PARAMS, 6, async (param) => {
		try {
			const u = new URL(baseUrl);
			u.searchParams.set(param, REDIRECT_TARGET);
			const r = await fetchRaw(u.toString(), { limit: 0, timeout: 8000 });
			const loc = r.headers['location'] || '';
			if ((r.status >= 300 && r.status < 400) && loc.includes('redirect-probe.invalid')) found.push(row('Открытый редирект', 'параметр ' + param + ' → ' + loc, u.toString(), 'bad'));
		} catch (e) { /* skip */ }
	});
	// also check common redirect paths
	for (const path of ['/redirect', '/r', '/go', '/out', '/link']) {
		try {
			const u = 'https://' + domain + path + '?url=' + enc(REDIRECT_TARGET);
			const r = await fetchRaw(u, { limit: 0, timeout: 8000 });
			const loc = r.headers['location'] || '';
			if ((r.status >= 300 && r.status < 400) && loc.includes('redirect-probe.invalid')) found.push(row('Открытый редирект', path + '?url=<внешний адрес>', u, 'bad'));
		} catch (e) { /* skip */ }
	}
	if (!found.length) return [row('Открытый редирект', 'в проверенных параметрах не обнаружен', '', 'ok')];
	return found;
}

// ---------------------------------------------------------------- host header injection
async function hostHeaderRows(ctx, domain) {
	const probe = 'evil-' + Math.random().toString(36).slice(2) + '.invalid';
	const rows = [];
	try {
		const r = await fetchRaw('https://' + domain + '/', { limit: 131072, timeout: 10000, headers: { Host: probe } });
		const loc = r.headers['location'] || '';
		if (loc.includes(probe)) rows.push(row('Host Header Injection', 'сайт перенаправляет на подставной Host: ' + loc, '', 'bad'));
		else if (r.body.includes(probe)) rows.push(row('Host Header Injection', 'подставной хост отразился в теле ответа', '', 'warn'));
		else rows.push(row('Host Header Injection', 'подставной Host в ответе не отразился', '', 'ok'));
	} catch (e) { rows.push(row('Host Header Injection', 'проверка не удалась: ' + e.message)); }
	// X-Forwarded-Host
	try {
		const r2 = await fetchRaw('https://' + domain + '/', { limit: 131072, timeout: 10000, headers: { 'X-Forwarded-Host': probe } });
		if (r2.body.includes(probe)) rows.push(row('X-Forwarded-Host Injection', 'подставной хост отразился в теле ответа', '', 'warn'));
	} catch (e) { /* skip */ }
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

// the history, up to TON_PAGES hundreds of operations, fetched once for all cards
const TON_PAGES = 6;
function tonEvents(ctx, v) {
	if (!ctx.events) {
		ctx.events = (async () => {
			const a = await tonAddress(ctx, v), account = tonOk(await tonGet('accounts/' + enc(a))), events = [];
			let before = '';
			for (let page = 0; page < TON_PAGES; page++) {
				const j = tonOk(await tonGet('accounts/' + enc(a) + '/events?limit=100' + before));
				events.push(...(j.events || []));
				if ((j.events || []).length < 100 || !j.next_from) return { me: account.address, account, events, cut: false };
				before = '&before_lt=' + enc(String(j.next_from));
			}
			return { me: account.address, account, events, cut: true };
		})();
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
		moves.push({ time: e.timestamp, type: act.type, in: incoming, peer: tonFriendly(other.address), name: other.name || '', icon: other.icon || '', scam: !!(other.is_scam || e.is_scam), amount: act.type === 'TonTransfer' ? BigInt(body.amount || 0) : 0n, jetton: act.type === 'JettonTransfer' && body.jetton ? units(body.amount || 0, body.jetton.decimals === undefined ? 9 : body.jetton.decimals) + ' ' + clip(body.jetton.symbol, 16) : '', item: act.type === 'NftItemTransfer' ? tonFriendly(body.nft) : '', event: e.event_id || '', coin: act.type === 'JettonTransfer' && body.jetton ? { amount: BigInt(body.amount || 0), asset: { id: body.jetton.address || body.jetton.symbol, symbol: clip(body.jetton.symbol, 16), decimals: body.jetton.decimals === undefined ? 9 : body.jetton.decimals } } : null, comment: body.comment || '' });
	}
	return moves;
}
// strangers send fractions of a coin to get their advertisement or their look-alike address into the history
const DUST = 10000000n;
const isDust = (m) => m.in && m.type === 'TonTransfer' && m.amount < DUST;
function withoutDust(moves) {
	const real = new Set(moves.filter((m) => !isDust(m)).map((m) => m.peer));
	const kept = moves.filter((m) => !isDust(m) || real.has(m.peer));
	return { kept, hidden: moves.length - kept.length, senders: new Set(moves.filter((m) => isDust(m) && !real.has(m.peer)).map((m) => m.peer)).size };
}
const dustRow = (d) => row('Спам', 'скрыто мелких переводов: ' + d.hidden + ' от ' + d.senders + ' отправителей (меньше 0,01 TON). Не копируйте адреса из них');

// an address that only takes money and passes all of it to one other wallet: how services give each client an address of their own
function depositOf(address, moves) {
	const coins = moves.filter((m) => m.type === 'TonTransfer' && !isDust(m));
	const got = coins.filter((m) => m.in).reduce((n, m) => n + m.amount, 0n);
	const out = coins.filter((m) => !m.in && m.amount >= 50000000n);
	const targets = [...new Set(out.map((m) => m.peer))];
	if (!got || targets.length !== 1) return null;
	const sent = out.reduce((n, m) => n + m.amount, 0n);
	if (sent * 10n < got * 9n) return null;
	const senders = new Map();
	for (const m of coins) if (m.in && m.amount >= 500000000n && m.peer !== address) { const s = senders.get(m.peer) || { peer: m.peer, name: m.name, sum: 0n }; s.sum += m.amount; senders.set(m.peer, s); }
	return { address, hot: targets[0], hotName: out[0].name, senders: [...senders.values()] };
}
async function tonDeposits(ctx, v) {
	const { me, events } = await tonEvents(ctx, v), found = [];
	const paid = tally(withoutDust(tonMoves(me, events)).kept).filter((p) => p.outSum >= 500000000n && !p.scam).sort((a, b) => (b.outSum > a.outSum ? 1 : -1)).slice(0, 6);
	for (const p of paid) {
		const account = tonOk(await tonGet('accounts/' + enc(p.peer))), theirs = tonOk(await tonGet('accounts/' + enc(p.peer) + '/events?limit=100')).events || [];
		// a wallet with a long history is a person or a service of its own, not an address made for one client
		if (theirs.length >= 100) continue;
		const d = depositOf(p.peer, tonMoves(account.address, theirs));
		if (d) found.push(d);
	}
	return found;
}
async function tonLinkedRows(ctx, v) {
	const self = tonFriendly((await tonEvents(ctx, v)).me), rows = [];
	for (const d of await tonDeposits(ctx, v)) {
		rows.push(row('Депозитный адрес', d.address + ' · всё пересылает на ' + (d.hotName || d.hot), tonLink(d.address), 'warn'));
		for (const s of d.senders.filter((x) => x.peer !== self)) {
			const r = row('Пополняет тот же адрес', (s.name ? s.name + ' · ' : '') + s.peer + ' · ' + units(s.sum, 9) + ' TON', tonLink(s.peer), 'warn');
			r.seek = s.peer;
			rows.push(r);
		}
	}
	if (rows.length) rows.push(row('Что это значит', 'Кошельки, пополняющие один депозитный адрес, скорее всего ведут к одному счёту в сервисе. Это признак, а не доказательство'));
	return rows;
}
async function tonHistoryRows(ctx, v) {
	const { me, events } = await tonEvents(ctx, v), d = withoutDust(tonMoves(me, events));
	const rows = d.kept.slice(0, 300).map((m) => {
		const what = m.type === 'TonTransfer' ? units(m.amount, 9) + ' TON' : m.jetton || (m.item ? 'NFT ' + short(m.item) : m.type);
		const r = row(day(m.time), (m.in ? '← получено ' : '→ отправлено ') + what + (m.in ? ' от ' : ' на ') + (m.name || m.peer) + (m.comment ? ' · «' + clip(m.comment, 90) + '»' : ''), tonLink(m.peer), m.scam ? 'warn' : undefined);
		r.seek = m.peer;
		return dress(r, { in: m.in, amount: what, who: m.name || m.peer, comment: clip(m.comment, 140) });
	});
	return d.hidden ? rows.concat([dustRow(d)]) : rows;
}
async function tonPeerRows(ctx, v) {
	const { me, events } = await tonEvents(ctx, v), d = withoutDust(tonMoves(me, events));
	const rows = peerRows(d.kept, 9, 'TON', tonLink);
	return d.hidden ? rows.concat([dustRow(d)]) : rows;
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
	if (!ctx.txs) {
		ctx.txs = (async () => {
			const all = [];
			let next = '';
			for (let page = 0; page < 6; page++) {
				const j = expect(await get(ETH_API + 'addresses/' + enc(a) + '/transactions' + next));
				all.push(...(j.items || []));
				if (!j.next_page_params) break;
				next = '?' + Object.entries(j.next_page_params).map(([k, v]) => enc(k) + '=' + enc(v === null ? 'null' : String(v))).join('&');
			}
			return all;
		})();
		ctx.txs.catch(() => { ctx.txs = null; });
	}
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
		ctx.txs = (async () => {
			const all = [];
			for (let start = 0; start < 300; start += 50) {
				const list = expect(await get('https://apilist.tronscanapi.com/api/filter/trc20/transfers?relatedAddress=' + enc(a) + '&limit=50&start=' + start)).token_transfers || [];
				all.push(...list);
				if (list.length < 50) break;
			}
			return all;
		})();
		ctx.txs.catch(() => { ctx.txs = null; });
	}
	return ctx.txs;
}
function tronMoves(a, list) {
	return list.map((t) => { const incoming = t.to_address === a, info = t.tokenInfo || {}, tag = incoming ? t.from_address_tag : t.to_address_tag; return { time: Math.floor((t.block_ts || 0) / 1000), in: incoming, peer: incoming ? t.from_address : t.to_address, name: (tag && (tag.from_address_tag || tag.to_address_tag)) || '', amount: BigInt(String(t.quant || 0).split('.')[0]), decimals: Number(info.tokenDecimal === undefined ? 6 : info.tokenDecimal), symbol: clip(info.tokenAbbr || '?', 16), scam: !!t.riskTransaction, id: t.transaction_id, contract: t.contract_address || info.tokenId || '' }; }).filter((m) => m.peer && m.peer !== a);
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
	const list = walletChecksOf(coin);
	if (!COIN_OF[coin]) return list;
	const read = (id, title, make, draw) => check(id, title, 'по истории переводов', async (v, ctx) => make(await bookOf(ctx, coin, v), v, ctx), draw);
	return [
		read('brief', 'Что нашлось', (b, v, ctx) => briefRows(b, coin, ctx.labels)),
		read('safety', 'Проверка перед переводом', (b, v, ctx) => safetyRows(v, b, coin, ctx.labels, ctx.known)),
		...list,
		read('flow', 'Пришло и ушло дальше', (b, v, ctx) => flowRows(b, coin, ctx.labels)),
		read('hours', 'Часы активности', (b) => hourRows(b, coin)),
	];
}
function walletChecksOf(coin) {
	const mk = (id, title, source, run, draw) => check(id, title, source, run, draw);
	const first = mk('wallet', 'Адрес', 'считается на этом компьютере', async (v) => walletRows(v));
	if (coin === 'TON') return [
		mk('account', 'Кошелёк', 'tonapi.io', (v, ctx) => tonAccountRows(ctx, v), 'stats'),
		mk('nfts', 'Подарки Telegram и NFT', 'tonapi.io', (v, ctx) => tonNftRows(ctx, v), 'gallery'),
		mk('peers', 'С кем были переводы', 'по истории до 600 событий, tonapi.io', (v, ctx) => tonPeerRows(ctx, v), 'peers'),
		mk('history', 'Операции', 'tonapi.io', (v, ctx) => tonHistoryRows(ctx, v), 'timeline'),
		mk('linked', 'Связанные кошельки', 'общие депозитные адреса, tonapi.io', (v, ctx) => tonLinkedRows(ctx, v)),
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
		check('dnsbrute', 'DNS-перебор', DNS_BRUTE_NAMES.length + ' частых имён', (v) => dnsBruteRows(v), 'names'),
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
		check('waf', 'WAF и CDN', 'заголовки ответа и пробный запрос', (v, ctx) => wafRows(ctx, v), 'checks'),
		check('crawl', 'Краулер', 'email, телефоны, соцсети и ссылки с главной', (v, ctx) => crawlRows(ctx, v)),
		check('deepcrawl', 'Глубокий краулер', 'до 20 страниц: email, телефоны, формы, соцсети', (v, ctx) => deepCrawlRows(ctx, v)),
		check('cvebanner', 'CVE по баннеру', 'сервер и X-Powered-By → известные CVE', (v, ctx) => cveBannerRows(ctx, v), 'checks'),
		check('jsendpoints', 'Эндпоинты в JS', 'API-пути и внутренние адреса в скриптах', (v, ctx) => jsEndpointsRows(ctx, v)),
	],
	audit: [
		check('paths', 'Открытые служебные файлы', PATHS.length + ' частых путей', (v, ctx) => exposedRows(ctx, v), 'checks'),
		check('keys', 'Ключи в JavaScript', 'скрипты самого сайта', (v, ctx) => scriptKeyRows(ctx, v), 'checks'),
		check('cors', 'CORS', 'запрос с чужим Origin', (v, ctx) => corsRows(ctx, v), 'checks'),
		check('methods', 'Методы сервера', 'запрос OPTIONS', (v, ctx) => methodRows(ctx, v), 'checks'),
		check('takeover', 'Перехват поддоменов', 'CNAME до 80 имён', (v, ctx) => takeoverRows(ctx, v), 'checks'),
		check('dirlist', 'Листинг папок', DIR_PATHS.length + ' частых папок', (v, ctx) => dirListRows(ctx, v), 'checks'),
		check('sqlxss', 'SQL и XSS пробы', 'URL-параметры и формы', (v, ctx) => sqlXssRows(ctx, v), 'checks'),
		check('nuclei', 'Nuclei-шаблоны', NUCLEI.length + ' проверок CVE и мискофигов', (v, ctx) => nucleiRows(ctx, v), 'checks'),
		check('portscan', 'TCP-сканер портов', COMMON_PORTS.length + ' портов через DNS', (v) => portScanRows(v), 'checks'),
		check('openredirect', 'Открытые редиректы', 'URL-параметры и пути', (v, ctx) => openRedirectRows(ctx, v), 'checks'),
		check('hostheader', 'Host Header Injection', 'Host и X-Forwarded-Host', (v, ctx) => hostHeaderRows(ctx, v), 'checks'),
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
		const graph = !dest.single && data.people && data.people.length > 1;
		const cards = graph ? peopleCards(data, when) : boardCards(data.subject, data.kind, data.sections, when, dest.single);
		if (data.picture && !dest.single && dest.picture !== false) {
			const img = await pictureData(data.picture).catch(() => null);
			if (img) Object.assign(cards[0], { img, ratio: 1 });
		}
		await window.__bsBoard.append(path, cards, { layout: graph ? 'free' : undefined, attach: !fresh && dest.attach, attachTo: !fresh ? dest.attachTo : null, reveal: dest.open, back: dest.back });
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
	for (const [key, text, on] of [['history', 'Хранить историю поиска (файл history.json в папке расширения, без шифрования)', plugin.data.history !== false], ['quick', 'Быстрая проверка: сначала только главное, остальное по кнопке', !!plugin.data.quick]]) {
		const l = parent.createEl('label', { cls: 'bos-check' }), i = l.createEl('input', { type: 'checkbox' });
		i.checked = on; l.createSpan({ text });
		i.addEventListener('change', async () => { plugin.data[key] = i.checked; await plugin.saveData(plugin.data); });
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

// ---------------------------------------------------------------- imported reports: clean, deduplicate, split into people, link them, find what they share
const JUNK_VALUE = /^(?:[-–—_.,:;*#?!/\\|\s]*|n\/?a|null|none|undefined|nan|false|true|нет|нет данных|не найдено|не указан\w*|не определ\w+|неизвестно|неизвестный|отсутствует|пусто|empty|\[\]|\{\})$/i;
const norm = (s) => String(s).toLowerCase().replace(/ё/g, 'е').replace(/\s+/g, ' ').replace(/^[\s.,;:"'«»()-]+|[\s.,;:"'«»()-]+$/g, '');
const SEP = '|';

// what each field is, by its name; a value must also look like what the name says
const KEY = {
	name: /^(фио|имя клиента|фио в оригинале|фио на английском|новое фио|предыдущее имя|имя и фамилия|полное имя|абонент|name|full name)$/i,
	birth: /^(день рождения|дата рождения|birth|birthday)$/i,
	phone: /^(телефон|номер телефона|phone)$/i,
	email: /^(e-?mail|почта)$/i,
	doc: /^(паспорт|снилс|инн|водительское удостоверение|загранпаспорт|огрн)$/i,
	address: /^(адрес|адрес регистрации|контактный адрес|адрес проживания|адрес владельца)$/i,
	user: /^(логин|имя пользователя|ник|username)$/i,
};
// only what can be used: who, how to reach, documents with who issued them and when, where they live
const ALLOW_KEY = /^(телефон|e-?mail|почта|паспорт|загранпаспорт|дата выдачи паспорта|кем выдан паспорт|орган, выдавший паспорт|код подразделения|срок действия паспорта|снилс|инн|водительское удостоверение|дата выдачи (ву|водительского удостоверения)|категории ву|орган, выдавший ву|подразделение гибдд|дата окончания (ву|действия ву)|адрес|адрес регистрации|контактный адрес|справочный адрес|полный адрес|адрес владельца|место рождения|гражданство|гос ?номер|vin( номер)?|модель тс|марка и модель|ссылка( на vk| vk.*)?|telegram id|max id|платформа|имя или id профиля|годы проживания|дата прописки)$/i;
const RELATION = /^(отец|мать|отчим|мачеха|супруг|супруга|жена|муж|брат|сестра|сын|дочь|ребенок|ребёнок|родитель|бабушка|дедушка|внук|внучка|опекун|родственник)$/i;
const KIND_LABEL = { phone: 'Телефон', email: 'Email', address: 'Адрес', link: 'Профиль', user: 'Ник' };

const phoneKey = (s) => {
	let d = String(s).replace(/\D/g, '');
	if (d.length === 11 && d[0] === '8') d = '7' + d.slice(1);
	if (d.length === 10) d = '7' + d;
	return d.length >= 11 && d.length <= 15 ? d : '';
};
const DATE = /(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{4})/;
// 01.01.YYYY and 01.01.1970 are what sources write when the date is not known
const dateKey = (s) => { const d = DATE.exec(s); const k = d ? d.slice(1, 4).map((x) => x.padStart(2, '0')).join('.') : ''; return /^01\.01\./.test(k) ? '' : k; };
const titled = (s) => (s === s.toUpperCase() ? s.toLowerCase() : s).replace(/(^|[\s-])(\p{L})/gu, (m, a, b) => a + b.toUpperCase());

// ---- names: Cyrillic and Latin spellings, slips of a letter and the endings of the two sexes are all the same person
const CYR = { а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z', и: 'i', й: 'i', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r', с: 's', т: 't', у: 'u', ф: 'f', х: 'kh', ц: 'ts', ч: 'ch', ш: 'sh', щ: 'sh', ъ: '', ы: 'i', ь: '', э: 'e', ю: 'iu', я: 'ia' };
const skeleton = (w) => norm(w).replace(/[а-я]/g, (c) => CYR[c]).replace(/yu|ju/g, 'iu').replace(/ya|ja/g, 'ia').replace(/ye/g, 'e').replace(/[yj]/g, 'i').replace(/x/g, 'ks').replace(/w/g, 'v').replace(/c(?![hk])/g, 'k').replace(/h/g, (m, i, s) => (/[kstcz]/.test(s[i - 1] || '') ? '' : 'kh')).replace(/(.)\1+/g, '$1');
const distance = (a, b) => {
	const row = Array.from({ length: b.length + 1 }, (_, i) => i);
	for (let i = 1; i <= a.length; i++) { let prev = row[0]; row[0] = i; for (let j = 1; j <= b.length; j++) { const t = row[j]; row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1)); prev = t; } }
	return row[b.length];
};
const sameWord = (a, b) => { const x = skeleton(a), y = skeleton(b), n = Math.min(x.length, y.length); return x === y || distance(x, y) <= (n >= 8 ? 2 : n >= 4 ? 1 : 0); };
const nameTokens = (s) => norm(s).split(/[\s-]+/).filter((t) => t.length > 1 && /\p{L}/u.test(t));
const isFullName = (s) => nameTokens(s).length >= 2 && !/\d|@|https?:|[:|]/.test(s) && String(s).length <= 80 && /\p{L}{2}/u.test(s);
const orders = (list) => (list.length <= 1 ? [list] : list.flatMap((t, i) => orders(list.filter((_, j) => j !== i)).map((rest) => [t, ...rest])));
const sameName = (a, b) => {
	const x = nameTokens(a), y = nameTokens(b), [small, big] = x.length <= y.length ? [x, y] : [y, x];
	if (small.length < 2) return false;
	if (small.every((t) => big.some((u) => sameWord(t, u)))) return true;
	// a name broken by a space or written in another order: compare the letters as one string
	const [few, many] = x.join('').length <= y.join('').length ? [x, y] : [y, x];
	const flat = skeleton(few.join('')), need = Math.floor(flat.length / 8);
	return many.length <= 4 && orders(many).some((o) => o.some((_, k) => distance(flat, skeleton(o.slice(0, k + 1).join(''))) <= need));
};
// "Иванов Иван 31.03.1997, 29 лет" → the name and the date apart
const splitName = (s) => { const born = dateKey(s); const name = String(s).replace(DATE, ' ').replace(/,?\s*\d+\s*(лет|года?)\b/gi, ' ').replace(/[,;|]+\s*$/g, ' ').replace(/\s+/g, ' ').trim(); return { name, born }; };
const namesIn = (s) => String(s).split(/\s*;\s*/).map(splitName).filter((n) => isFullName(n.name));

// cells holding several values become a row each, placeholders and empty cells go, the same value written twice stays once
const SPLIT_KEY = /телефон|phone|снилс|инн|e-?mail|почт|паспорт|водител|место|город|ник|логин|документ/i;
const PLACE_KEY = /^(место рождения|город|город рождения)$/i;
const placeOf = (s) => norm(String(s).replace(/(?<![\p{L}\d])(?:rus|russia|россия|рф|г|город)(?![\p{L}\d])/giu, ' ').replace(/[,.]+/g, ' '));
const addressId = (s) => norm(String(s).replace(/(?<![\p{L}\d])(?:г|ул|д|кв|дом|квартира|город|улица|обл|область|р-н|район|пр|просп|пер|рф|россия|rus)(?![\p{L}\d])\.?/giu, ' ').replace(/[^\p{L}\d]+/gu, ' '));
const keepKey = (key) => ALLOW_KEY.test(key) || KEY.name.test(key) || KEY.birth.test(key) || RELATION.test(key) || /^(связь с лицом|фамилия|имя|отчество)$/i.test(key) || ROLES.some(([re]) => re.test(key));
function cleanRows(rows) {
	const seen = new Set(), out = [];
	for (const r of rows) {
		const key = String(r[0]).trim(), whole = String(r[1] || '').replace(/\s+/g, ' ').trim();
		if (!whole || JUNK_VALUE.test(key) || !keepKey(key)) continue;
		const parts = SPLIT_KEY.test(key) && /[,;]/.test(whole) && !/^https?:/i.test(whole) && !KEY.address.test(key) ? whole.split(/\s*[,;]\s*/) : [whole];
		for (const part of parts) {
			let value = part.trim();
			if (!value || JUNK_VALUE.test(value)) continue;
			const phone = KEY.phone.test(key) ? phoneKey(value) : '';
			let id = phone || norm(value);
			if (PLACE_KEY.test(key)) { id = placeOf(value); if (!id) continue; value = titled(id); }
			else if (KEY.address.test(key)) id = addressId(value);
			if (KEY.doc.test(key)) { const num = /\d[\d\s]{4,}\d/.exec(value); if (num) id = num[0].replace(/\s/g, ''); }
			id = norm(key) + SEP + id;
			if (seen.has(id)) { const at = out.findIndex((o) => o.id === id); if (at >= 0 && value.length > out[at][1].length && KEY.doc.test(key)) out[at][1] = value; continue; }
			seen.add(id);
			const made = row(key, phone ? '+' + phone : value, r[2], r[3]); made.id = id; out.push(made);
		}
	}
	return out;
}

// what a record says about who it is
function identifiersOf(rows) {
	const names = [], birth = [], ids = [], rel = [];
	const add = (kind, key, show, label) => { if (key && !ids.some((i) => i.kind === kind && i.key === key)) ids.push({ kind, key, show, label: label || KIND_LABEL[kind] || kind }); };
	const part = (re) => (rows.find((r) => re.test(String(r[0]).trim())) || [])[1];
	const joined = [part(/^фамилия$/i), part(/^имя$/i), part(/^отчество$/i)].filter(Boolean).join(' ');
	if (isFullName(joined)) names.push(splitName(joined));
	for (const [k, v, url] of rows) {
		const key = String(k).trim(), value = String(v);
		if (/^(фамилия|имя|отчество)$/i.test(key)) continue;
		if (KEY.name.test(key)) { const n = splitName(value); if (isFullName(n.name)) names.push(n); continue; }
		if (KEY.birth.test(key)) { const d = dateKey(value); if (d) birth.push(d); continue; }
		if (RELATION.test(key)) { for (const n of namesIn(value)) rel.push({ label: key.toLowerCase(), name: n.name, born: n.born }); continue; }
		if (/^связь с лицом$/i.test(key)) { for (const n of namesIn(value)) rel.push({ label: '', name: n.name, born: n.born }); continue; }
		if (/^https?:\/\//i.test(url || value)) { try { const u = new URL(url || value); add('link', u.hostname.replace(/^www\./, '') + u.pathname.replace(/\/+$/, '').toLowerCase(), url || value); } catch (e) { /* not an address */ } continue; }
		if (KEY.email.test(key)) { const em = /[^\s@<>()"',;]+@[^\s@]+\.[^\s@.]{2,}/.exec(value); if (em) add('email', em[0].toLowerCase(), em[0].toLowerCase()); continue; }
		if (KEY.phone.test(key)) { const p = phoneKey(value); if (p) add('phone', p, '+' + p); continue; }
		if (KEY.doc.test(key)) { const num = /\d[\d\s]{4,}\d/.exec(value), d = num ? num[0].replace(/\s/g, '') : ''; if (d.length >= 6) add('doc', key.toLowerCase() + ':' + d, value, titled(key.toLowerCase()).replace(/^Снилс$/, 'СНИЛС').replace(/^Инн$/, 'ИНН')); continue; }
		if (KEY.address.test(key)) { const a = norm(value); if (a.length >= 8 && /\p{L}{3}/u.test(a) && !DATE.test(value)) add('address', a, value); continue; }
		if (KEY.user.test(key)) add('user', norm(key + ' ' + value), value);
	}
	return { names, birth, ids, rel };
}

// records → people. A person is a name; a phone or an address that two names share is an intersection, not a reason to merge them
function splitPeople(records) {
	const recs = records.map((rec, i) => Object.assign({ i }, rec, identifiersOf(rec.rows)));
	const people = [];
	for (const r of recs.filter((x) => x.names.length)) {
		const born = r.birth.concat(r.names.map((n) => n.born).filter(Boolean));
		const sameBirth = (p) => born.some((b) => p.birth.has(b));
		// the same date of birth and a shared name word: a surname changed by marriage
		const word = (p) => p.names.some((n) => r.names.some((m) => nameTokens(n).some((t) => t.length >= 4 && nameTokens(m.name).some((u) => sameWord(t, u)))));
		const home = people.find((p) => p.names.some((n) => r.names.some((m) => sameName(n, m.name))) && !(p.birth.size && born.length && !sameBirth(p))) || people.find((p) => born.length && sameBirth(p) && word(p));
		const p = home || people[people.push({ names: [], birth: new Set(), recs: [] }) - 1];
		p.recs.push(r); p.names.push(...r.names.map((n) => n.name)); for (const b of born) p.birth.add(b);
	}
	const loose = [];
	for (const r of recs.filter((x) => !x.names.length)) {
		const owners = people.filter((p) => p.recs.some((q) => q.ids.some((a) => r.ids.some((b) => a.kind !== 'address' && a.key === b.key))));
		if (owners.length === 1) owners[0].recs.push(r); else loose.push(r);
	}
	return { people, loose };
}

function personName(p) {
	const count = new Map();
	for (const n of p.names) count.set(n.trim(), (count.get(n.trim()) || 0) + 1);
	const cyr = (s) => (/[а-яё]/i.test(s) ? 1 : 0);
	return titled([...count.entries()].sort((a, b) => cyr(b[0]) - cyr(a[0]) || b[1] - a[1] || b[0].length - a[0].length)[0][0]);
}

const rank = (key) => { const i = ['phone', 'email', 'doc', 'address', 'user'].findIndex((k) => KEY[k].test(String(key).trim())); return i < 0 ? 9 : i; };
const mergedRows = (recs) => ({ rows: cleanRows(recs.flatMap((r) => r.rows)).filter((r) => !KEY.name.test(r[0]) && !KEY.birth.test(r[0]) && !/^(имя|фамилия|отчество)$/i.test(r[0]) && !RELATION.test(r[0]) && !/^связь с лицом$/i.test(r[0])).map((r, i) => [r, i]).sort((a, b) => rank(a[0][0]) - rank(b[0][0]) || a[1] - b[1]).map((p) => p[0]), sources: [...new Set(recs.map((r) => r.title))] });
const basisLabel = (s) => (/билет|рейс/i.test(s) ? 'поездки вместе' : /гостиниц|отел/i.test(s) ? 'одна гостиница' : /родств/i.test(s) ? 'родственная связь' : String(s).toLowerCase().replace(/^связь по /, 'общее: '));
const viaOf = (title) => (/билет|рейс/i.test(title) ? 'поездки вместе' : /гостиниц|отел/i.test(title) ? 'одна гостиница' : /родств/i.test(title) ? 'родственная связь' : 'связь');

// a record can speak of several people: the one it is about, the one a ticket is for, the one an insurance covers, the owner of a car
const ROLES = [
	[/получателя билета$/i, 'получатель билета'],
	[/застрахованного лица$/i, 'застрахованное лицо'],
	[/владельца( автомобиля)?$/i, 'владелец авто'],
];
const roleBase = (key) => (/^(фио|имя)/i.test(key) ? 'ФИО' : /паспорт/i.test(key) ? 'Паспорт' : /рожд/i.test(key) ? 'День рождения' : /^адрес/i.test(key) ? 'Адрес' : '');
function foldDocs(rows) {
	const list = rows.slice(), take = (re) => { const i = list.findIndex((r) => re.test(String(r[0]).trim())); return i < 0 ? '' : list.splice(i, 1)[0][1]; };
	const fold = (key, details) => {
		const hits = list.filter((r) => String(r[0]).trim().toLowerCase() === key);
		if (hits.length !== 1) return;
		const extra = details.map(([re, label]) => { const v = take(re); return v ? label + v : ''; }).filter(Boolean);
		if (extra.length) hits[0] = list[list.indexOf(hits[0])] = row(hits[0][0], hits[0][1] + ' · ' + extra.join(' · '), hits[0][2], hits[0][3]);
	};
	fold('паспорт', [[/^дата выдачи паспорта$/i, 'выдан '], [/^(кем выдан паспорт|орган, выдавший паспорт)$/i, ''], [/^код подразделения$/i, 'код '], [/^срок действия паспорта$/i, 'до ']]);
	fold('водительское удостоверение', [[/^дата выдачи (ву|водительского удостоверения)$/i, 'выдано '], [/^(орган, выдавший ву|подразделение гибдд)$/i, ''], [/^категории ву$/i, 'категории '], [/^дата окончания (ву|действия ву)$/i, 'до ']]);
	return list;
}
function expandRoles(records) {
	const out = [];
	records.forEach((rec, g) => {
		const main = [], by = new Map();
		for (const r of rec.rows) {
			const role = ROLES.find(([re]) => re.test(String(r[0]).trim()));
			if (!role) { main.push(r); continue; }
			const base = roleBase(String(r[0]).trim());
			if (!base) continue;
			if (!by.has(role[1])) by.set(role[1], []);
			by.get(role[1]).push(row(base, r[1], r[2], r[3]));
		}
		out.push({ title: rec.title, rows: main, group: g });
		for (const [role, rows] of by) out.push({ title: rec.title, rows, group: g, role });
	});
	return out;
}

// the whole import: sections in, { sections, people, shared, relations } out
function organise(data) {
	const records = expandRoles(data.sections.map((s) => ({ title: s.title, rows: foldDocs(cleanRows(s.rows)) }))).map((r) => Object.assign(r, { rows: cleanRows(r.rows) })).filter((r) => r.rows.length);
	const { people, loose } = splitPeople(records);
	const out = Object.assign({}, data, { sections: [], people: [], shared: [], relations: [], mainIndex: -1 });
	if (!people.length) { out.sections = records.map((r) => ({ title: r.title, rows: r.rows })); return out; }

	const find = (name, born) => people.findIndex((p) => p.names.some((n) => sameName(n, name)) && !(p.birth.size && born && !p.birth.has(born)));
	const at = (name, born, stub) => { let i = find(name, born); if (i < 0 && stub && people.length < 40) { people.push({ names: [name], birth: new Set(born ? [born] : []), recs: [], stub: true }); i = people.length - 1; } return i; };

	// who is who to whom: the fields "Отец", "Мать", "Связь с лицом" of a record, and the linked persons of the report
	const seen = new Set(), relations = [];
	const relate = (a, b, label) => { if (a < 0 || b < 0 || a === b) return; const key = [Math.min(a, b), Math.max(a, b), label].join(SEP); if (!seen.has(key)) { seen.add(key); relations.push({ a, b, label }); } };
	for (const p of people.slice()) for (const r of p.recs) {
		const me = people.indexOf(p), via = viaOf(r.title);
		for (const x of r.rel) { const him = at(x.name, x.born, true); if (x.label) relate(him, me, x.label); else relate(me, him, via); }
	}
	for (let i = 0; i < people.length; i++) for (let j = i + 1; j < people.length; j++) {
		const a = people[i], b = people[j];
		if (a.birth.size && b.birth.size && ![...a.birth].some((d) => b.birth.has(d)) && a.names.some((n) => b.names.some((m) => sameName(n, m)))) relate(i, j, 'то же ФИО, другая дата рождения');
	}
	for (const p of people.slice()) for (const r of p.recs.filter((x) => x.role)) { const owner = people.findIndex((q) => q.recs.some((x) => x.group === r.group && !x.role)); relate(owner, people.indexOf(p), r.role); }
	const main = data.main ? at(data.main.name, data.main.born, true) : -1;
	for (const l of data.linked || []) { const him = at(l.name, l.born, true); if (main >= 0) relate(main, him, basisLabel(l.basis)); }

	const holders = new Map();
	people.forEach((p, i) => {
		for (const r of p.recs) for (const id of r.ids) { const k = id.kind + SEP + id.key; if (!holders.has(k)) holders.set(k, { kind: id.kind, show: id.show, label: id.label, who: new Set() }); holders.get(k).who.add(i); }
	});
	const shared = [...holders.values()].filter((h) => h.who.size > 1);

	const others = (i, r) => {
		const id = identifiersOf([r]).ids[0], h = id && holders.get(id.kind + SEP + id.key);
		return h && h.who.size > 1 ? [...h.who].filter((j) => j !== i).map((j) => personName(people[j])) : [];
	};
	out.people = people.map((p, i) => {
		const m = mergedRows(p.recs);
		return { name: personName(p), born: [...p.birth][0] || '', stub: !!p.stub, main: i === main, rows: m.rows.map((r) => { const w = others(i, r); return w.length ? row(r[0], r[1] + ' · также у: ' + w.join(', '), r[2], r[3]) : r; }), sources: m.sources };
	});
	out.shared = shared.map((h) => ({ kind: h.kind, show: h.show, label: h.label, who: [...h.who] }));
	out.relations = relations;
	out.mainIndex = main;

	const who = (i) => out.people[i].name;
	if (out.people.length > 1) {
		out.sections.push({ title: 'Личности', source: 'отчёт', rows: out.people.map((p) => row(p.name + (p.main ? ' (основная)' : ''), (p.born ? p.born + ' · ' : '') + (p.stub ? 'только упоминается' : p.rows.length + ' полей · источников: ' + p.sources.length))) });
		if (relations.length) out.sections.push({ title: 'Связи', source: 'отчёт', rows: relations.map((r) => row(r.label ? r.label[0].toUpperCase() + r.label.slice(1) : 'Связь', who(r.b) + ' — ' + who(r.a))) });
		if (shared.length) out.sections.push({ title: 'Пересечения', source: 'отчёт', rows: shared.map((h) => row(h.label, h.show + ' — у: ' + [...h.who].map(who).join(', '), undefined, 'warn')) });
	}
	for (const p of out.people.filter((x) => !x.stub)) out.sections.push({ title: p.name, source: 'источников: ' + p.sources.length, rows: (p.born ? [row('День рождения', p.born)] : []).concat(p.rows, p.sources.length ? [row('Источники', p.sources.join(', '))] : []) });
	if (loose.length) {
		const have = new Set(out.people.flatMap((p) => p.rows.map((r) => norm(r[0]) + SEP + norm(r[1]))));
		const m = mergedRows(loose); m.rows = m.rows.filter((r) => !have.has(norm(r[0]) + SEP + norm(r[1])));
		if (m.rows.length) out.sections.push({ title: 'Без имени', source: 'источников: ' + m.sources.length, rows: m.rows });
	}
	return out;
}

// a real graph: the main person under the subject, relatives and companions in rows by distance, a link says who is who,
// what several people share hangs in the last row. People who nothing ties to anybody stay in the note only
function peopleCards(data, when) {
	const W = 340, GAP = 70, VGAP = 90, PER = 4, mid = (PER * (W + GAP) - GAP) / 2;
	const tall = (text, w) => Math.min(900, 48 + String(text).split('\n').reduce((n, line) => n + Math.max(1, Math.ceil(line.length / Math.max(10, (w - 30) / 7.5))), 0) * 21);
	const tied = new Set(data.relations.flatMap((r) => [r.a, r.b]).concat(data.shared.flatMap((h) => h.who)));
	const keep = data.people.map((p, i) => (p.main || tied.has(i) || p.rows.length >= 4 ? i : -1)).filter((i) => i >= 0).slice(0, 36);
	const local = new Map(keep.map((g, k) => [g, k])), people = keep.map((g) => data.people[g]), n = people.length;
	const rel = data.relations.filter((r) => local.has(r.a) && local.has(r.b)).map((r) => ({ a: local.get(r.a), b: local.get(r.b), label: r.label }));
	const rootAt = local.has(data.mainIndex) ? local.get(data.mainIndex) : 0;
	const depth = Array(n).fill(-1); depth[rootAt] = 0;
	for (let q = [rootAt]; q.length;) { const i = q.shift(); for (const r of rel) { const j = r.a === i ? r.b : r.b === i ? r.a : -1; if (j >= 0 && depth[j] < 0) { depth[j] = depth[i] + 1; q.push(j); } } }
	const far = Math.max(0, ...depth) + 1;
	for (let i = 0; i < n; i++) if (depth[i] < 0) depth[i] = far;
	const brief = (p) => { let a = 0; const list = p.rows.filter((r) => !(KEY.address.test(r[0]) && ++a > 4)); return list.concat(a > 4 ? [['Ещё адресов', String(a - 4)]] : []); };
	const text = (p) => '## ' + titled(p.name) + (p.main ? ' · основная' : '') + (p.born ? '\n\n' + p.born : '') + (p.rows.length ? '\n\n' + brief(p).slice(0, 24).map((r) => '- ' + r[0] + ': ' + code(r[1])).join('\n') : '\n\nтолько упоминается в отчёте');
	const cards = [{ text: '## ' + code(data.subject).slice(1, -1) + '\n\n' + data.kind + ' · ' + when + '\n\nЛичностей в отчёте: ' + data.people.length, w: 300, x: Math.round(mid - 150), y: 0, color: '#c98b59', links: [] }];
	const index = new Map(), xs = new Map(); let y = tall(cards[0].text, 300) + VGAP;
	for (let d = 0; d <= far; d++) {
		let list = people.map((_, i) => i).filter((i) => depth[i] === d);
		if (!list.length) continue;
		// neighbours already placed pull a person under them, so lines stay short
		const pull = (i) => { const near = rel.map((r) => (r.a === i ? r.b : r.b === i ? r.a : -1)).filter((j) => xs.has(j)); return near.length ? near.reduce((s, j) => s + xs.get(j), 0) / near.length : Infinity; };
		list = list.map((i) => [i, pull(i)]).sort((a, b) => a[1] - b[1] || a[0] - b[0]).map((p) => p[0]);
		for (let from = 0; from < list.length; from += PER) {
			const line = list.slice(from, from + PER);
			line.forEach((i, k) => {
				const x = Math.round(mid - W / 2 + (k - (line.length - 1) / 2) * (W + GAP));
				xs.set(i, x + W / 2); index.set(i, cards.length);
				cards.push({ text: text(people[i]), w: W, x, y, color: people[i].main ? '#c98b59' : people[i].stub ? '#6b6b6b' : '', links: [] });
			});
			y += Math.max(...line.map((i) => tall(text(people[i]), W))) + VGAP;
		}
	}
	cards[index.get(rootAt)].links.push({ from: 0 });
	for (const r of rel) cards[index.get(r.b)].links.push({ from: index.get(r.a), label: r.label || '' });
	for (let i = 0; i < n; i++) if (i !== rootAt && !rel.some((r) => r.a === i || r.b === i)) cards[index.get(i)].links.push({ from: 0 });
	data.shared.map((h) => ({ h, who: h.who.filter((g) => local.has(g)).map((g) => local.get(g)) })).filter((x) => x.who.length > 1).slice(0, 24).forEach(({ h, who }, k) => {
		const at = who.reduce((s, i) => s + xs.get(i), 0) / who.length;
		cards.push({ text: '**Общее: ' + h.label + '**\n\n' + code(h.show), w: 280, x: Math.round(at - 140), y: y + Math.floor(k / 3) * 130, color: '#d6b43c', links: who.map((i) => ({ from: index.get(i) })) });
	});
	return cards.slice(0, 200);
}

// ---------------------------------------------------------------- sherlock / osint report import
// Parses .txt reports in === Section === / Key: Value format and opens SaveModal

function parseSherlockTxt(text) {
	// Split into top-level sections by === Title ===
	const lines = text.replace(/\r\n/g, '\n').split('\n');
	const sections = [];
	let cur = null;
	for (const line of lines) {
		const m = line.match(/^===\s+(.+?)\s+===\s*$/);
		if (m) {
			if (cur) sections.push(cur);
			cur = { title: m[1], lines: [] };
		} else if (cur) {
			cur.lines.push(line);
		}
	}
	if (cur) sections.push(cur);
	return sections;
}

const SKIP_KEYS = new Set(['источник записи', 'вид', 'выгрузка сформирована', 'исходный отчёт создан', 'сборка сохранена', 'ссылка на отчёт', 'записей', 'источников в найденных записях']);

function sectionRows(lines) {
	const rows = [];
	for (const line of lines) {
		if (!line.trim() || /^\s{2,}/.test(line)) continue;
		const ci = line.indexOf(': ');
		if (ci < 1) continue;
		const key = line.slice(0, ci).trim();
		const val = line.slice(ci + 2).trim();
		if (!val || SKIP_KEYS.has(key.toLowerCase())) continue;
		const isLink = /^https?:\/\//i.test(val);
		rows.push(row(key, val, isLink ? val : ''));
	}
	return rows;
}

function parseSocials(lines) {
	// repeated Platform / Имя или ID / Ссылка triplets
	const rows = [];
	let platform = '', name = '', link = '';
	const flush = () => {
		if (platform || name || link) {
			rows.push(row(platform || 'Профиль', name || link, link));
			platform = ''; name = ''; link = '';
		}
	};
	for (const line of lines) {
		if (!line.trim()) { flush(); continue; }
		const ci = line.indexOf(': ');
		if (ci < 1) continue;
		const key = line.slice(0, ci).trim().toLowerCase();
		const val = line.slice(ci + 2).trim();
		if (key === 'платформа') { flush(); platform = val; }
		else if (key === 'имя или id профиля') { name = val; }
		else if (key === 'ссылка') { link = val; }
	}
	flush();
	return rows;
}

function sherlockToData(text) {
	const raw = parseSherlockTxt(text);
	if (!raw.length) return null;

	const result = { subject: '', kind: 'phone', sections: [] };

	// Find subject from "Общая сводка"
	const summary = raw.find((s) => s.title === 'Общая сводка');
	if (summary) {
		for (const line of summary.lines) {
			const ci = line.indexOf(': ');
			if (ci < 1) continue;
			const key = line.slice(0, ci).trim().toLowerCase();
			const val = line.slice(ci + 2).trim();
			if ((key === 'телефон' || key === 'email') && !result.subject) result.subject = val;
		}
	}

	// skip: "Об отчёте" (meta noise), "Источники в найденных записях" (just counts)

	// "Общая сводка"
	if (summary) {
		const r = sectionRows(summary.lines);
		if (r.length) result.sections.push({ title: 'Общая сводка', rows: r });
	}

	// "Социальные профили"
	const socials = raw.find((s) => /^Социальные профили/.test(s.title));
	if (socials) {
		const r = parseSocials(socials.lines);
		if (r.length) result.sections.push({ title: 'Социальные профили', rows: r });
	}

	// Individual records after "Записи по источникам"
	const recStart = raw.findIndex((s) => s.title === 'Записи по источникам');
	if (recStart >= 0) {
		for (let i = recStart + 1; i < raw.length; i++) {
			const sec = raw[i];
			// one section holds many records, a blank line apart; each is about its own person
			let block = [];
			const flush = () => { const r = sectionRows(block); if (r.length) result.sections.push({ title: sec.title, rows: r }); block = []; };
			for (const line of sec.lines) { if (line.trim()) block.push(line); else flush(); }
			flush();
		}
	}

	// the main person and those the report links to him, with the ground of the link
	const persons = raw.find((x) => /^Личности/.test(x.title));
	if (persons) for (const line of persons.lines) { const m = /^(.+?)\s*\|\s*Основная личность/i.exec(line); if (m) { result.main = splitName(m[1]); break; } }
	const linked = raw.find((x) => /^Связанные лица/.test(x.title));
	if (linked) {
		result.linked = [];
		for (const line of linked.lines) { const m = /^(\S.*?)\s*\|\s*(.+?)\s*\|\s*Упоминаний/.exec(line); if (m) { const n = splitName(m[1]); if (isFullName(n.name)) result.linked.push({ name: n.name, born: n.born, basis: m[2] }); } }
	}

	if (!result.subject && result.sections.length) {
		// fallback: use first non-empty value
		const first = result.sections[0].rows[0];
		if (first) result.subject = first[1];
	}

	return result.sections.length ? organise(result) : null;
}

// ---------------------------------------------------------------- Sherlock bot modal
const SHERLOCK_URL = 'http://127.0.0.1:7823';

async function sherlockQuery(q) {
	let resp;
	try {
		resp = await requestUrl({ url: SHERLOCK_URL + '/search?q=' + encodeURIComponent(q), method: 'GET' });
	} catch (e) {
		throw new Error('сервер не запущен — запусти F:\\GithubRepos\\sherlock-bridge\\server.py');
	}
	const json = resp.json;
	if (!json || !json.ok) throw new Error(json && json.error || 'нет ответа от бота');
	return json.text;
}

class SherlockModal extends Modal {
	constructor(plugin) { super(plugin.app); this.plugin = plugin; }

	onOpen() {
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Sherlock · @Nebosklon_bot');
		const c = this.contentEl;

		c.createDiv({ text: 'Телефон, email или имя — запрос уйдёт боту @Nebosklon_bot через локальный мост. Запросы платные.', cls: 'bos-muted' });

		const f = c.createDiv({ cls: 'bos-field' });
		f.createDiv({ text: 'Запрос', cls: 'bos-label' });
		const inp = f.createEl('input', { type: 'text', attr: { placeholder: '+79001234567 / email / имя', spellcheck: 'false' } });
		inp.focus();

		const status = c.createDiv({ cls: 'bos-muted', text: '' });

		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		button(foot, '', 'Отмена').addEventListener('click', () => this.close());
		const ok = button(foot, 'lucide-send', 'Отправить', 'mod-cta');

		const run = async () => {
			const q = inp.value.trim();
			if (!q) { new Notice('Введите запрос'); return; }
			ok.disabled = true;
			status.setText('Отправляю боту… ожидаю ответ (до 60 с)');
			try {
				const text = await sherlockQuery(q);
				const data = sherlockToData(text);
				if (!data) throw new Error('не удалось разобрать ответ бота');
				status.setText('');
				this.close();
				new SaveModal(this.plugin, data, null).open();
			} catch (e) {
				status.setText('');
				ok.disabled = false;
				new Notice('Sherlock: ' + e.message, 7000);
			}
		};

		ok.addEventListener('click', run);
		inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
	}

	onClose() { this.contentEl.empty(); }
}

class ImportModal extends Modal {
	constructor(plugin) { super(plugin.app); this.plugin = plugin; }

	onOpen() {
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Импорт отчёта');
		const c = this.contentEl;
		c.createDiv({ text: 'Загрузите .txt-файл отчёта Sherlock или аналогичного OSINT-инструмента (формат === Раздел === / Ключ: Значение).', cls: 'bos-muted' });
		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		button(foot, '', 'Отмена').addEventListener('click', () => this.close());
		button(foot, 'lucide-upload', 'Выбрать файл', 'mod-cta').addEventListener('click', () => {
			const inp = document.createElement('input');
			inp.type = 'file';
			inp.accept = '.txt,text/plain';
			inp.addEventListener('change', async () => {
				const f = inp.files[0];
				if (!f) return;
				const text = await f.text();
				const data = sherlockToData(text);
				if (!data || !data.sections.length) { new Notice('Не удалось разобрать файл — проверьте формат', 5000); return; }
				this.close();
				new SaveModal(this.plugin, data, null).open();
			});
			inp.click();
		});
	}

	onClose() { this.contentEl.empty(); }
}

// ---------------------------------------------------------------- small parts the tab is made of, and how rows are drawn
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
		if (level) left.createSpan({ cls: 'bos-dot', attr: LEVEL_WORD[level] ? { 'aria-label': LEVEL_WORD[level] } : {} });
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

// ---------------------------------------------------------------- following the money
// A chain of transfers: who sent on, hop after hop, after the money had arrived. It is not proof that the same coins
// went further: a wallet mixes what it holds, and inside an exchange the trail ends altogether.
const coinAsset = (symbol, decimals) => ({ id: symbol, symbol, decimals });
const isNative = (a) => (a.id === a.symbol ? 1 : 0);
const TOKEN_WARNING = 'Это токен, а не основная монета сети. Выпустить токен может кто угодно, а мошеннические умеют записывать переводы «от имени» чужого кошелька: сверьте адрес контракта.';
const TRACE_NETWORKS = new Set(['TON', 'Bitcoin', 'Litecoin', 'Ethereum и совместимые сети', 'Tron']);
const walletKey = (coin, a) => (coin === 'Ethereum и совместимые сети' ? a.toLowerCase() : a);

// the same shape for every network: {address, label, scam, cut, list: [{time, in, peer, name, scam, asset, amount, url}]}
// `cut` says that the history shown is only the latest part. An `amount` of null: the ledger does not say who gave how much
function tonLedger(me, events) {
	const list = [];
	for (const m of tonMoves(me, events)) {
		let asset = null, amount = null;
		if (m.type === 'TonTransfer') { asset = coinAsset('TON', 9); amount = m.amount; } else if (m.coin) { asset = m.coin.asset; amount = m.coin.amount; }
		if (asset) list.push({ time: m.time, in: m.in, peer: m.peer, name: m.name, scam: m.scam, asset, amount, url: m.event ? 'https://tonviewer.com/transaction/' + enc(m.event) : tonLink(m.peer) });
	}
	return list;
}
function utxoLedger(coin, a, txs) {
	const asset = coinAsset(UTXO[coin].symbol, 8), list = [], page = coin === 'Bitcoin' ? 'https://blockstream.info/tx/' : 'https://litecoinspace.org/tx/';
	for (const t of txs) {
		const { moves } = utxoFlows(a, [t]);
		for (const m of moves) list.push({ time: (t.status && t.status.block_time) || 0, in: m.in, peer: m.peer, name: '', scam: false, asset, amount: m.in && !m.amount ? null : m.amount, url: page + enc(t.txid) });
	}
	return list;
}
// the free explorers fail now and then: one more try before giving up
const twice = (job) => job().catch(() => sleepFor(1500).then(job));
async function ledger(coin, address, ctx) {
	const own = {};
	if (coin === 'TON') {
		const { account, events, cut } = await tonEvents(ctx || own, address);
		return { address: tonFriendly(account.address), label: account.name || '', scam: !!account.is_scam, cut, list: tonLedger(account.address, events) };
	}
	if (UTXO[coin]) { const txs = await utxoTxs(own, coin, address); return { address, label: '', scam: false, cut: txs.length >= 100, list: utxoLedger(coin, address, txs) }; }
	if (coin === 'Ethereum и совместимые сети') {
		// only the operations are required; without the label or the token list the chain is still built, and says it is partial
		let partial = false;
		const optional = (job) => job.catch(() => { partial = true; return {}; });
		const [info, txs, tokens] = await Promise.all([optional(get(ETH_API + 'addresses/' + enc(address)).then(expect)), twice(() => { own.txs = null; return ethTxs(own, address); }), optional(get(ETH_API + 'addresses/' + enc(address) + '/token-transfers?type=ERC-20').then(expect))]);
		const list = ethMoves(address, txs).filter((m) => m.amount > 0n).map((m) => ({ time: m.time, in: m.in, peer: m.peer, name: m.name, scam: m.scam, asset: coinAsset('ETH', 18), amount: m.amount, url: 'https://eth.blockscout.com/tx/' + enc(m.id) }));
		for (const t of tokens.items || []) {
			const token = t.token || {}, incoming = String((t.to || {}).hash || '').toLowerCase() === address.toLowerCase(), other = (incoming ? t.from : t.to) || {}, id = token.address_hash || token.address;
			if (!other.hash || !id || other.hash.toLowerCase() === address.toLowerCase()) continue;
			list.push({ time: Math.floor(Date.parse(t.timestamp) / 1000), in: incoming, peer: other.hash, name: other.ens_domain_name || other.name || '', scam: !!other.is_scam, asset: { id, symbol: clip(token.symbol || '?', 16), decimals: Number((t.total && t.total.decimals) || token.decimals || 0) }, amount: BigInt((t.total && t.total.value) || 0), url: 'https://eth.blockscout.com/tx/' + enc(t.transaction_hash || t.tx_hash || '') });
		}
		return { address, label: info.name || info.ens_domain_name || '', scam: !!info.is_scam, cut: partial || (txs || []).length >= 300 || (tokens.items || []).length >= 50, list };
	}
	if (coin === 'Tron') {
		const raw = await tronTransfers(own, address);
		return { address, label: '', scam: false, cut: raw.length >= 300, list: tronMoves(address, raw).map((m) => ({ time: m.time, in: m.in, peer: m.peer, name: m.name, scam: m.scam, asset: { id: m.contract || m.symbol, symbol: m.symbol, decimals: m.decimals }, amount: m.amount, url: 'https://tronscan.org/#/transaction/' + enc(m.id) })) };
	}
	throw new Error('для этой сети цепочка не строится');
}

// coins met in the wallet's history in the wanted direction, the most frequent first
function assetsOf(list, direction) {
	const seen = new Map();
	for (const m of list) if (m.in === (direction === 'in') && m.amount !== 0n) { const a = seen.get(m.asset.id) || { ...m.asset, count: 0 }; a.count++; seen.set(m.asset.id, a); }
	// the network's own coin first: whoever likes can issue a token and flood a wallet with it
	return [...seen.values()].sort((x, y) => isNative(y) - isNative(x) || y.count - x.count);
}

// where one wallet's money went (or came from), by counterparty. `bound`: only after it arrived (before it left)
function flowsOf(list, direction, assetId, bound) {
	const by = new Map();
	for (const m of list) {
		if (m.in !== (direction === 'in') || m.asset.id !== assetId || m.amount === 0n) continue;
		if (bound && (direction === 'in' ? m.time > bound : m.time < bound)) continue;
		let p = by.get(m.peer);
		if (!p) by.set(m.peer, (p = { peer: m.peer, name: '', scam: false, sum: 0n, unknown: 0, items: [], first: m.time, last: m.time }));
		if (m.name) p.name = m.name;
		if (m.scam) p.scam = true;
		if (m.amount === null) p.unknown++; else p.sum += m.amount;
		p.items.push(m); p.first = Math.min(p.first, m.time); p.last = Math.max(p.last, m.time);
	}
	return [...by.values()].sort((x, y) => (y.sum > x.sum ? 1 : y.sum < x.sum ? -1 : y.items.length - x.items.length));
}

const BUSY = 40; // this many different counterparties is how a service looks, not a person
const SERVICE_NAME = /exchange|binance|bybit|okx|huobi|htx|kucoin|mexc|gate\.?io|kraken|coinbase|bitget|whitebit|garantex|fragment|wallet|swap|dex|bridge|mixer|tornado|casino|bank|pay|обмен|биржа/i;

// the chain as a tree grown breadth first from the wallet that was asked about
class MoneyTrail {
	constructor(coin, root, options, load) {
		this.coin = coin;
		this.options = Object.assign({ direction: 'out', asset: '', depth: 3, branches: 4, share: 0.02, limit: 30 }, options);
		this.load = load || ((a) => ledger(coin, a, {}));
		this.ledgers = new Map();
		this.nodes = new Map();
		this.edges = [];
		this.root = this.add(root, 0, null);
		this.asset = null;
		this.stopped = false;
	}
	add(address, depth, parent) {
		const node = { id: walletKey(this.coin, address), address, depth, parent, label: '', scam: false, bound: 0, got: 0n, unknown: 0, stop: '', open: false, hidden: 0, error: '', cut: false };
		this.nodes.set(node.id, node);
		return node;
	}
	history(node) {
		let h = this.ledgers.get(node.id);
		if (!h) { h = this.load(node.address); this.ledgers.set(node.id, h); h.catch(() => this.ledgers.delete(node.id)); }
		return h;
	}
	// adds the next hop under a node; `forced` is the user asking for it by hand
	async expand(node, forced) {
		const { direction, branches, share, limit } = this.options;
		node.error = '';
		let book;
		try { book = await this.history(node); } catch (e) { node.error = e.message || String(e); return []; }
		node.label = node.label || book.label; node.scam = node.scam || book.scam; node.cut = book.cut;
		if (!this.asset) {
			const found = assetsOf(book.list, direction);
			this.asset = found.find((a) => a.id === this.options.asset) || found[0] || null;
		}
		if (!this.asset) { node.open = true; node.stop = 'empty'; return []; }
		if (node !== this.root && !forced && new Set(book.list.map((m) => m.peer)).size >= BUSY) { node.stop = 'busy'; return []; }
		const flows = flowsOf(book.list, direction, this.asset.id, node === this.root ? 0 : node.bound);
		const total = flows.reduce((n, f) => n + f.sum, 0n), least = forced ? 0n : (total * BigInt(Math.round(share * 10000))) / 10000n;
		// small change and dust sent to catch the eye are left out unless the user asks for the whole hop
		const kept = flows.filter((f) => f.unknown || f.sum >= least).slice(0, forced ? branches * 3 : branches);
		node.open = true; node.stop = ''; node.hidden = flows.length - kept.length;
		if (!flows.length) node.stop = book.cut ? 'cut' : 'rest';
		const added = [];
		for (const f of kept) {
			const id = walletKey(this.coin, f.peer);
			let child = this.nodes.get(id);
			if (!child) {
				if (this.nodes.size >= (forced ? limit + 40 : limit)) { node.hidden++; continue; }
				child = this.add(f.peer, node.depth + 1, node);
				child.label = f.name; child.scam = f.scam;
				child.bound = direction === 'in' ? f.last : f.first;
				if (f.name && isService(f.name)) child.stop = 'service';
				added.push(child);
			}
			if (this.edges.some((e) => e.a === node.id && e.b === id)) continue;
			child.got += f.sum; child.unknown += f.unknown;
			this.edges.push({ a: node.id, b: id, sum: f.sum, unknown: f.unknown, count: f.items.length, first: f.first, last: f.last, share: total ? Number((f.sum * 1000n) / total) / 1000 : 0, items: f.items, back: child.parent !== node });
		}
		return added;
	}
	async run(onStep) {
		this.stopped = false;
		const queue = [this.root];
		while (queue.length && !this.stopped) {
			const node = queue.shift();
			if (node.open || node.stop === 'service' || node.depth >= this.options.depth) continue;
			queue.push(...(await this.expand(node, false)));
			if (onStep) onStep(node);
		}
	}
	// from the starting wallet to this one, each hop with its transfers
	chain(id) {
		const path = [];
		for (let n = this.nodes.get(id); n; n = n.parent) path.unshift(n);
		return path.map((node, i) => ({ node, edge: i ? this.edges.find((e) => e.a === path[i - 1].id && e.b === node.id) : null }));
	}
	amount(sum, unknown) {
		const known = this.asset ? units(sum, this.asset.decimals) + ' ' + this.asset.symbol : '0';
		return unknown ? (sum ? known + ' и ещё ' : '') + 'переводов без суммы: ' + unknown : known;
	}
}

const STOP_TEXT = { service: 'помечен как биржа или сервис: дальше деньги смешиваются с чужими', busy: 'очень много контрагентов, похоже на сервис', rest: 'дальше переводов не видно', cut: 'история обрезана: нужных переводов в последней части нет', empty: 'переводов в эту сторону нет' };
// a personal domain like "usesberbank.ton" only contains the word: it has to stand on its own there
function isService(name) {
	if (!/\.(ton|t\.me)$/i.test(name)) return SERVICE_NAME.test(name);
	return name.replace(/\.(ton|t\.me)$/i, '').split(/[^\p{L}]+/u).some((part) => { const m = SERVICE_NAME.exec(part); return !!m && m[0].length === part.length; });
}
const when = (seconds) => (seconds ? new Date(seconds * 1000).toISOString().slice(0, 16).replace('T', ' ') : '—');

// the chain to one wallet as rows, for the note
function chainRows(trail, id) {
	const rows = [];
	if (trail.asset && !isNative(trail.asset)) rows.push(row('Внимание', TOKEN_WARNING + ' ' + trail.asset.id, '', 'warn'));
	for (const { node, edge } of trail.chain(id)) {
		rows.push(row(edge ? 'Шаг ' + node.depth : 'Начало', (node.label ? node.label + ' · ' : '') + node.address, '', node.scam ? 'bad' : undefined));
		if (edge) rows.push(row(trail.options.direction === 'in' ? 'Отсюда пришло' : 'Сюда ушло', trail.amount(edge.sum, edge.unknown) + ' · переводов: ' + edge.count + ' · ' + when(edge.first) + (edge.count > 1 ? ' … ' + when(edge.last) : ''), (edge.items[0] && edge.items[0].url) || ''));
		if (node.stop) rows.push(row('Остановка', STOP_TEXT[node.stop]));
	}
	return rows;
}

// places in a left-to-right drawing: a column per hop, children kept together next to their parent
function trailLayout(trail, w, h, gapX, gapY) {
	const kids = new Map();
	for (const n of trail.nodes.values()) if (n.parent) { let l = kids.get(n.parent.id); if (!l) kids.set(n.parent.id, (l = [])); l.push(n); }
	const at = new Map();
	let next = 0;
	const place = (n) => {
		const own = kids.get(n.id) || [];
		let y;
		if (!own.length) { y = next; next += h + gapY; } else { const ys = own.map(place); y = (ys[0] + ys[ys.length - 1]) / 2; }
		at.set(n.id, { x: n.depth * (w + gapX), y });
		return y;
	};
	place(trail.root);
	let width = 0, height = 0;
	for (const p of at.values()) { width = Math.max(width, p.x + w); height = Math.max(height, p.y + h); }
	return { at, width, height };
}

function trailCards(trail, when_) {
	const spots = trailLayout(trail, 340, 190, 220, 50).at, ids = [...trail.nodes.keys()];
	return ids.map((id, i) => {
		const n = trail.nodes.get(id), p = spots.get(id);
		const title = n === trail.root ? '## Начало цепочки\n\n' : n.label ? '**' + n.label.replace(/[^\p{L}\p{N} ._-]+/gu, ' ').slice(0, 60) + '**\n\n' : '';
		const notes = [n.scam ? 'мошеннический по метке обозревателя' : '', n.stop ? STOP_TEXT[n.stop] : '', n === trail.root ? (trail.options.direction === 'in' ? 'откуда пришли ' : 'куда ушли ') + (trail.asset ? trail.asset.symbol : '') + ' · ' + when_ : ''].filter(Boolean);
		return {
			text: title + code(n.address) + (notes.length ? '\n\n' + notes.join('\n') : ''), w: 340, x: Math.round(p.x), y: Math.round(p.y),
			color: n === trail.root ? '#c98b59' : n.scam ? '#e5484d' : n.stop === 'service' || n.stop === 'busy' ? '#d6b43c' : '',
			// arrows on the board always point the way the money moved
			links: trail.edges.filter((e) => e.b === id).map((e) => ({ from: ids.indexOf(e.a), reverse: trail.options.direction === 'in', label: trail.amount(e.sum, e.unknown) })),
		};
	});
}

// ---------------------------------------------------------------- the chain on screen
const NODE_W = 236, NODE_H = 96, GAP_X = 150, GAP_Y = 18;
const SVG = 'http://www.w3.org/2000/svg';

function drawTrailPanel(parent, entity, view) {
	const coin = coinOf(entity.value);
	if (!TRACE_NETWORKS.has(coin)) { parent.createDiv({ text: 'Для сети ' + coin + ' цепочка пока не строится: нет открытого источника с отправителями и получателями.', cls: 'bx-glass bos-note' }); return; }
	const state = entity.trace || (entity.trace = { direction: 'out', asset: '', depth: 3, branches: 4, trail: null, pick: '' });
	const panel = parent.createDiv({ cls: 'bos-trace' });
	const bar = panel.createDiv({ cls: 'bx-glass bos-trace-bar' });
	const status = panel.createDiv({ cls: 'bos-trace-status', attr: { role: 'status' } });
	const stage = panel.createDiv({ cls: 'bx-glass bos-trace-stage' });
	const detail = panel.createDiv({ cls: 'bx-glass bos-trace-detail' });
	panel.createDiv({ text: 'Это цепочка переводов, а не доказательство, что дальше пошли те же самые деньги: кошелёк смешивает всё, что на нём лежит, а внутри биржи след обрывается. Смотрится только последняя часть истории каждого кошелька.', cls: 'bos-muted bos-foot' });

	const seg = (items, get_, set) => {
		const box = bar.createDiv({ cls: 'bos-segmented', attr: { role: 'group' } });
		for (const [v, label] of items) {
			const b = box.createEl('button', { text: label, cls: v === get_() ? 'is-on' : '', attr: { 'aria-pressed': String(v === get_()) } });
			b.addEventListener('click', () => { set(v); for (const x of box.children) { x.classList.toggle('is-on', x === b); x.setAttribute('aria-pressed', String(x === b)); } });
		}
	};
	const pickOne = (label, items, current, set) => {
		const l = bar.createEl('label', { cls: 'bos-trace-field' }); l.createSpan({ text: label });
		const s = l.createEl('select', { cls: 'dropdown' });
		for (const [v, t] of items) s.createEl('option', { text: t, attr: { value: String(v) } });
		s.value = String(current); s.addEventListener('change', () => set(s.value));
		return s;
	};
	seg([['out', 'Куда ушли'], ['in', 'Откуда пришли']], () => state.direction, (v) => { state.direction = v; state.asset = ''; fillAssets(); });
	const assetSelect = pickOne('Монета', [['', 'самая частая']], '', (v) => { state.asset = v; });
	pickOne('Шагов', [1, 2, 3, 4, 5].map((n) => [n, String(n)]), state.depth, (v) => { state.depth = +v; });
	pickOne('Ветвей', [[2, '2 крупнейшие'], [4, '4 крупнейшие'], [8, '8 крупнейших']], state.branches, (v) => { state.branches = +v; });
	const start = button(bar, 'lucide-route', 'Построить цепочку', 'mod-cta');
	const stop = button(bar, 'lucide-square', 'Стоп');
	stop.style.display = 'none';

	let rootBook = null;
	const loadRoot = () => { if (!rootBook) { rootBook = ledger(coin, entity.value, {}); rootBook.catch(() => { rootBook = null; }); } return rootBook; };
	async function fillAssets() {
		try {
			const book = await loadRoot(), found = assetsOf(book.list, state.direction);
			assetSelect.empty();
			for (const a of found.slice(0, 20)) assetSelect.createEl('option', { text: a.symbol + ' · переводов ' + a.count + (a.id === a.symbol ? '' : ' · ' + short(a.id)), attr: { value: a.id } });
			if (!found.length) assetSelect.createEl('option', { text: 'переводов нет', attr: { value: '' } });
			if (found.some((a) => a.id === state.asset)) assetSelect.value = state.asset; else state.asset = assetSelect.value;
		} catch (e) { status.setText('Историю не получить: ' + e.message); }
	}

	function actions() {
		const trail = state.trail;
		const acts = status.createDiv({ cls: 'bos-trace-actions' });
		const board = button(acts, 'lucide-layout-dashboard', 'Цепочку на доску');
		board.disabled = !boardsReady();
		board.addEventListener('click', async () => {
			board.disabled = true;
			try { await view.trailToBoard(trail, entity); } catch (e) { new Notice('На доску не добавлено: ' + e.message, 6000); }
			board.disabled = false;
		});
		button(acts, 'lucide-copy', 'Скопировать всё').addEventListener('click', () => copy([...trail.nodes.keys()].filter((id) => ![...trail.nodes.values()].some((n) => n.parent && n.parent.id === id)).map((id) => rowsText(chainRows(trail, id))).join('\n\n'), 'Цепочки'));
	}

	function render() {
		const trail = state.trail;
		stage.empty(); detail.empty();
		if (!trail) { stage.createDiv({ text: 'Выберите направление и нажмите «Построить цепочку».', cls: 'bos-trace-empty' }); return; }
		const { at, width, height } = trailLayout(trail, NODE_W, NODE_H, GAP_X, GAP_Y);
		const canvas = stage.createDiv({ cls: 'bos-trace-canvas' });
		canvas.style.width = width + 24 + 'px'; canvas.style.height = height + 24 + 'px';
		const svg = canvas.appendChild(document.createElementNS(SVG, 'svg'));
		svg.setAttribute('width', String(width + 24)); svg.setAttribute('height', String(height + 24));
		const path = new Set(state.pick ? trail.chain(state.pick).map((s) => s.node.id) : []);
		const incoming = trail.options.direction === 'in';
		for (const e of trail.edges) {
			const a = at.get(e.a), b = at.get(e.b), x1 = a.x + NODE_W + 12, y1 = a.y + NODE_H / 2 + 12, x2 = b.x + 12, y2 = b.y + NODE_H / 2 + 12;
			const back = x2 <= x1;
			const on = path.has(e.a) && path.has(e.b) && !e.back;
			const line = svg.appendChild(document.createElementNS(SVG, 'path'));
			line.setAttribute('d', back ? 'M' + (a.x + 12 + NODE_W / 2) + ' ' + (a.y + 12) + ' C ' + (a.x + NODE_W / 2) + ' ' + (a.y - 40) + ' ' + (x2 + NODE_W / 2) + ' ' + (b.y - 40) + ' ' + (x2 + NODE_W / 2) + ' ' + (b.y + 12) : 'M' + x1 + ' ' + y1 + ' C ' + (x1 + GAP_X / 2) + ' ' + y1 + ' ' + (x2 - GAP_X / 2) + ' ' + y2 + ' ' + x2 + ' ' + y2);
			line.setAttribute('class', 'bos-edge' + (on ? ' is-on' : '') + (e.back ? ' is-back' : ''));
			line.setAttribute('stroke-width', String(1.5 + Math.round(e.share * 2)));
			if (!e.back) {
				const flow = svg.appendChild(document.createElementNS(SVG, 'path'));
				flow.setAttribute('d', line.getAttribute('d'));
				flow.setAttribute('class', 'bos-stream' + (incoming ? ' is-in' : '') + (on ? ' is-on' : ''));
			}
			if (!back) {
				const tag = canvas.createDiv({ cls: 'bos-edge-tag' + (on ? ' is-on' : '') });
				tag.style.left = x2 - GAP_X + 8 + 'px'; tag.style.top = y2 - 36 + 'px'; tag.style.width = GAP_X - 16 + 'px';
				tag.createDiv({ text: (incoming ? '← ' : '→ ') + (e.unknown && !e.sum ? 'сумма неизвестна' : units(e.sum, trail.asset.decimals, 4) + ' ' + trail.asset.symbol) });
				tag.createDiv({ text: when(e.first).slice(0, 10) + (e.count > 1 ? ' · ×' + e.count : ''), cls: 'bos-edge-when' });
			}
		}
		for (const n of trail.nodes.values()) {
			const p = at.get(n.id);
			const box = canvas.createDiv({ cls: 'bos-node' + (n === trail.root ? ' is-root' : '') + (n.scam ? ' is-bad' : n.stop === 'service' || n.stop === 'busy' ? ' is-stop' : '') + (path.has(n.id) ? ' is-on' : '') + (state.pick === n.id ? ' is-picked' : ''), attr: { tabindex: '0', role: 'button', 'aria-label': 'Кошелёк ' + n.address } });
			const came = trail.came || (trail.came = new Set());
			if (!came.has(n.id)) { came.add(n.id); box.addClass('is-new'); box.style.animationDelay = n.depth * 120 + 'ms'; }
			box.style.left = p.x + 12 + 'px'; box.style.top = p.y + 12 + 'px'; box.style.width = NODE_W + 'px'; box.style.height = NODE_H + 'px';
			const head = box.createDiv({ cls: 'bos-node-head' });
			picture(head, '', n.label || n.address, 'is-round is-small', view);
			const words = head.createDiv({ cls: 'bos-node-words' });
			words.createDiv({ text: n.label || (n === trail.root ? 'Начало' : 'Кошелёк'), cls: 'bos-node-name' });
			words.createDiv({ text: short(n.address), cls: 'bos-node-address' });
			box.createDiv({ text: n.error ? 'не получено: ' + n.error : n.scam ? 'мошеннический по метке' : n.stop === 'service' ? 'биржа или сервис: стоп' : n.stop === 'busy' ? 'похоже на сервис: стоп' : n.stop ? STOP_TEXT[n.stop] : n.open ? 'раскрыт' + (n.hidden ? ', скрыто ещё: ' + n.hidden : '') : 'не раскрыт', cls: 'bos-node-note', attr: { title: n.stop ? STOP_TEXT[n.stop] : '' } });
			if (!n.open && !n.error) {
				const more = box.createEl('button', { cls: 'bos-node-more', attr: { 'aria-label': 'Раскрыть следующий шаг' } });
				setIcon(more, 'lucide-plus');
				more.addEventListener('click', (ev) => { ev.stopPropagation(); open(n); });
			}
			const choose = () => { state.pick = n.id; const x = stage.scrollLeft, y = stage.scrollTop; render(); stage.scrollLeft = x; stage.scrollTop = y; };
			box.addEventListener('click', choose);
			box.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') choose(); });
		}
		if (state.pick && trail.nodes.has(state.pick)) renderDetail(trail);
		else detail.createDiv({ text: 'Нажмите на кошелёк, чтобы увидеть путь денег до него по шагам.', cls: 'bos-muted' });
	}

	function renderDetail(trail) {
		const node = trail.nodes.get(state.pick), steps = trail.chain(state.pick);
		const head = detail.createDiv({ cls: 'bos-detail-head' });
		head.createDiv({ text: node === trail.root ? 'Начальный кошелёк' : 'Путь до кошелька: шагов ' + (steps.length - 1), cls: 'bos-title' });
		if (!node.open) button(head, 'lucide-plus', 'Раскрыть дальше').addEventListener('click', () => open(node));
		else if (node.hidden) button(head, 'lucide-chevrons-right', 'Показать мелкие').addEventListener('click', () => { trail.options.share = 0; open(node); });
		if (node !== trail.root) button(head, 'lucide-scan-search', 'Проверить кошелёк').addEventListener('click', () => view.lookup(node.address));
		button(head, 'lucide-file-text', 'Путь в заметку…').addEventListener('click', () => view.saveRows('Цепочка до ' + short(node.address), 'цепочка переводов', chainRows(trail, node.id)));
		const list = detail.createDiv({ cls: 'bos-steps' });
		steps.forEach(({ node: n, edge }) => {
			if (edge) {
				const hop = list.createDiv({ cls: 'bos-hop' });
				icon(hop, trail.options.direction === 'in' ? 'lucide-arrow-up' : 'lucide-arrow-down');
				const words = hop.createDiv();
				words.createDiv({ text: trail.amount(edge.sum, edge.unknown) + ' · переводов: ' + edge.count, cls: 'bos-hop-sum' });
				const links = words.createDiv({ cls: 'bos-hop-links' });
				for (const t of edge.items.slice(0, 6)) link(links, when(t.time) + (t.amount === null ? '' : ' · ' + units(t.amount, trail.asset.decimals, 4)), t.url);
				if (edge.items.length > 6) links.createSpan({ text: 'и ещё ' + (edge.items.length - 6), cls: 'bos-muted' });
			}
			const line = list.createDiv({ cls: 'bos-step' + (n.scam ? ' is-bad' : '') });
			picture(line, '', n.label || n.address, 'is-round is-small', view);
			const words = line.createDiv({ cls: 'bos-node-words' });
			if (n.label) words.createDiv({ text: n.label, cls: 'bos-node-name' });
			value(words, n.address);
			if (n.stop) words.createDiv({ text: STOP_TEXT[n.stop], cls: 'bos-muted' });
		});
	}

	function working(on) { start.disabled = on; stop.style.display = on ? '' : 'none'; }
	function report_(text) {
		status.empty();
		status.createSpan({ text });
		if (state.trail && state.trail.asset && !isNative(state.trail.asset)) status.createDiv({ text: TOKEN_WARNING + ' ' + state.trail.asset.id, cls: 'bos-trace-warning' });
		if (state.trail && state.trail.edges.length) actions();
	}
	const summary = () => 'Кошельков: ' + state.trail.nodes.size + ', переводов между ними: ' + state.trail.edges.reduce((n, e) => n + e.count, 0) + (state.trail.asset ? ' · ' + state.trail.asset.symbol : '');

	async function open(node) {
		const trail = state.trail;
		working(true); report_('Раскрываю ' + short(node.address) + '…');
		await trail.expand(node, true);
		if (state.trail !== trail) return;
		state.pick = node.id; working(false); render(); report_(summary());
	}

	start.addEventListener('click', async () => {
		working(true); report_('Получаю историю начального кошелька…');
		const trail = new MoneyTrail(coin, entity.value, { direction: state.direction, asset: state.asset, depth: state.depth, branches: state.branches }, (a) => (a === entity.value ? loadRoot() : ledger(coin, a, {})));
		state.trail = trail; state.pick = '';
		render();
		await trail.run(() => { if (state.trail !== trail) return; render(); report_('Иду по цепочке: кошельков ' + trail.nodes.size + (coin === 'TON' && !KEYS.tonapi ? ' (без ключа TonAPI медленно)' : '') + '…'); });
		if (state.trail !== trail) return;
		working(false); render();
		report_(trail.root.error ? 'Не получено: ' + trail.root.error : (trail.stopped ? 'Остановлено. ' : 'Готово. ') + summary());
	});
	stop.addEventListener('click', () => { if (state.trail) state.trail.stopped = true; });

	render();
	if (state.trail) report_(summary());
	fillAssets();
}

// ---------------------------------------------------------------- what a wallet's history says: summary, passing through, hours, safety, comparison, graph
const COIN_OF = { TON: ['TON', 9, 10000000n], Bitcoin: ['BTC', 8, 1000n], Litecoin: ['LTC', 8, 100000n], Tron: ['USDT', 6, 100000n], 'Ethereum и совместимые сети': ['ETH', 18, 100000000000000n] };

// one address has several spellings on TON (EQ…, UQ…, 0:…): labels and matches go by what they stand for
function addressKey(a) {
	const s = String(a || '').trim();
	if (/^[EUk0]Q[A-Za-z0-9_+\/-]{46}$/.test(s)) {
		const b = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
		let hex = ''; for (let i = 2; i < 34; i++) hex += b.charCodeAt(i).toString(16).padStart(2, '0');
		return (b.charCodeAt(1) === 255 ? '-1:' : '0:') + hex;
	}
	return /^(0x|0:|-1:)/i.test(s) ? s.toLowerCase() : s;
}
const labelOf = (labels, a) => (labels && labels[addressKey(a)]) || '';
const named = (labels, peer, name) => { const l = labelOf(labels, peer); return (l ? '[' + l + '] ' : '') + (name ? name + ' · ' : '') + peer; };

// the wallet's history once for all the cards that read it
function bookOf(ctx, coin, v) {
	if (!ctx.book) { ctx.book = ledger(coin, v, ctx); ctx.book.catch(() => { ctx.book = null; }); }
	return ctx.book;
}

// the coin that is counted: the network's own, on Tron the token met most often
function mainMoves(book, coin) {
	const [symbol, decimals, dust] = COIN_OF[coin];
	let id = symbol;
	if (coin === 'Tron') { const n = new Map(); for (const m of book.list) n.set(m.asset.id, (n.get(m.asset.id) || 0) + 1); id = [...n].sort((a, b) => b[1] - a[1])[0]?.[0] || symbol; }
	const all = book.list.filter((m) => m.asset.id === id && m.amount !== null);
	const real = new Set(all.filter((m) => !(m.in && m.amount < dust)).map((m) => m.peer));
	const moves = all.filter((m) => !(m.in && m.amount < dust && !real.has(m.peer))).sort((a, b) => a.time - b.time);
	const first = moves[0];
	return { moves, dust: all.length - moves.length, symbol: first ? first.asset.symbol : symbol, decimals: first ? first.asset.decimals : decimals };
}

function totals(moves, incoming) {
	const by = new Map();
	for (const m of moves) {
		if (m.in !== incoming || !m.peer) continue;
		const p = by.get(m.peer) || { peer: m.peer, name: '', sum: 0n, n: 0 };
		p.sum += m.amount; p.n++; if (m.name) p.name = m.name; by.set(m.peer, p);
	}
	return [...by.values()].sort((a, b) => (b.sum > a.sum ? 1 : b.sum < a.sum ? -1 : 0));
}
const sumOf = (list) => list.reduce((n, p) => n + p.sum, 0n);

// money that came and left again soon: each incoming transfer with the first outgoing one after it
function passes(moves, within) {
	const used = new Set(), out = [];
	for (let i = 0; i < moves.length; i++) {
		const a = moves[i];
		if (!a.in || !a.amount) continue;
		for (let j = i + 1; j < moves.length && moves[j].time - a.time <= within; j++) {
			const b = moves[j];
			// at least half of what came, so that a fee or a small purchase does not count as passing it on
			if (b.in || used.has(j) || b.amount * 2n < a.amount || b.amount > a.amount * 2n) continue;
			used.add(j); out.push({ in: a, out: b, wait: b.time - a.time }); break;
		}
	}
	return out;
}
const spell = (s) => (s < 90 ? s + ' с' : s < 5400 ? Math.round(s / 60) + ' мин' : Math.round(s / 3600) + ' ч');

function briefRows(book, coin, labels) {
	const { moves, dust, symbol, decimals } = mainMoves(book, coin), rows = [];
	const money = (n) => units(n, decimals, 4) + ' ' + symbol;
	if (book.scam) rows.push(row('Внимание', 'обозреватель помечает этот адрес как мошеннический', '', 'bad'));
	if (!moves.length) { rows.push(row('Переводы', 'переводов ' + symbol + ' в прочитанной части истории нет')); return rows; }
	const from = totals(moves, true), to = totals(moves, false), quick = passes(moves, 3600), came = moves.filter((m) => m.in).length;
	rows.push(row('Период', day(moves[0].time) + ' — ' + day(moves[moves.length - 1].time) + (book.cut ? ' (прочитана только последняя часть истории)' : ' (вся история)'), '', book.cut ? 'warn' : undefined));
	rows.push(row('Пришло', money(sumOf(from)) + ' · переводов: ' + came + ' · отправителей: ' + from.length));
	rows.push(row('Ушло', money(sumOf(to)) + ' · переводов: ' + (moves.length - came) + ' · получателей: ' + to.length));
	for (const [title, list] of [['Главный источник', from], ['Главный получатель', to]]) for (const p of list.slice(0, 3)) {
		const r = row(title, named(labels, p.peer, p.name) + ' · ' + money(p.sum) + ' (' + p.n + ')'); r.seek = p.peer; rows.push(r);
	}
	rows.push(row('Что не входит', 'покупки NFT, обмены и переводы токенов в этих суммах не считаются'));
	if (came && quick.length) rows.push(row('Транзит', quick.length + ' из ' + came + ' поступлений ушли дальше в течение часа', '', quick.length * 2 >= came && quick.length > 2 ? 'warn' : undefined));
	if (dust) rows.push(row('Спам', 'мелких переводов от незнакомцев не учтено: ' + dust));
	return rows;
}

function flowRows(book, coin, labels) {
	const { moves, symbol, decimals } = mainMoves(book, coin), money = (n) => units(n, decimals, 4) + ' ' + symbol;
	return passes(moves, 86400).reverse().slice(0, 40).map((p) => {
		const r = row(day(p.in.time), money(p.in.amount) + ' от ' + named(labels, p.in.peer, p.in.name) + ' → через ' + spell(p.wait) + ' ' + money(p.out.amount) + ' на ' + named(labels, p.out.peer, p.out.name), p.out.url, p.wait < 600 ? 'warn' : undefined);
		r.seek = p.out.peer; return r;
	});
}

function hourCounts(moves) {
	const h = Array(24).fill(0);
	// only what the owner sends says when the owner is awake
	for (const m of moves) if (!m.in) h[new Date(m.time * 1000).getUTCHours()]++;
	return h;
}
function hourRows(book, coin) {
	const h = hourCounts(mainMoves(book, coin).moves), total = h.reduce((a, b) => a + b, 0), most = Math.max(...h);
	if (total < 5) return [row('Часы', 'исходящих переводов слишком мало, чтобы судить')];
	let quiet = 0, at = 0;
	for (let s = 0; s < 24; s++) { let n = 0; for (let k = 0; k < 8; k++) n += h[(s + k) % 24]; if (s === 0 || n < quiet) { quiet = n; at = s; } }
	const rows = h.map((n, i) => (n ? row(String(i).padStart(2, '0') + ':00 UTC', '▇'.repeat(Math.max(1, Math.round((20 * n) / most))) + ' ' + n) : null)).filter(Boolean);
	rows.unshift(row('Тише всего', 'с ' + String(at).padStart(2, '0') + ':00 до ' + String((at + 8) % 24).padStart(2, '0') + ':00 UTC (' + quiet + ' из ' + total + '). Если это сон, часовой пояс около UTC' + (((2 - at + 36) % 24) - 12 >= 0 ? '+' : '') + (((2 - at + 36) % 24) - 12) + ' — это только догадка'));
	return rows;
}

// an address that looks like a known one by its ends is the usual way to steal a transfer
const ends = (a) => { const s = String(a); return s.slice(2, 6) + '|' + s.slice(-4); };
function lookalikesOf(address, known) {
	return [...new Set(known)].filter((k) => k && addressKey(k) !== addressKey(address) && ends(k) === ends(address));
}
function safetyRows(address, book, coin, labels, known) {
	const { moves, dust } = mainMoves(book, coin), rows = [], mine = labelOf(labels, address);
	if (mine) rows.push(row('Ваша метка', mine, '', /мошен|scam|обман/i.test(mine) ? 'bad' : undefined));
	if (book.scam) rows.push(row('Обозреватель', 'помечен как мошеннический: не переводите', '', 'bad'));
	const twins = lookalikesOf(address, (known || []).concat(moves.map((m) => m.peer)));
	for (const t of twins) rows.push(row('Похож на другой', 'начало и конец совпадают с ' + t + '. Возможна подмена адреса', '', 'bad'));
	if (!moves.length) rows.push(row('История', 'переводов не было: проверить получателя не по чему', '', 'warn'));
	else {
		const age = (Date.now() / 1000 - moves[0].time) / 86400;
		if (!book.cut && age < 30) rows.push(row('Возраст', 'первый перевод ' + Math.max(0, Math.round(age)) + ' дн. назад', '', 'warn'));
		if (moves.length < 5) rows.push(row('История', 'переводов всего ' + moves.length, '', 'warn'));
	}
	if (dust > 10) rows.push(row('Спам', 'на этот адрес шлют много мелочи (' + dust + '): не копируйте адреса из его истории', '', 'warn'));
	if (!rows.some((r) => r[3])) rows.push(row('Итог', 'явных тревожных признаков нет. Это не гарантия', '', 'ok'));
	return rows;
}

function compareRows(a, bookA, b, bookB, coin, labels) {
	const x = mainMoves(bookA, coin), y = mainMoves(bookB, coin), rows = [];
	const money = (n) => units(n, x.decimals, 4) + ' ' + x.symbol, keys = (moves, incoming) => new Map(totals(moves, incoming).map((p) => [addressKey(p.peer), p]));
	const direct = x.moves.filter((m) => addressKey(m.peer) === addressKey(b));
	if (direct.length) rows.push(row('Напрямую', 'переводов между ними: ' + direct.length, '', 'warn'));
	for (const [title, incoming] of [['Общий источник', true], ['Общий получатель', false]]) {
		const one = keys(x.moves, incoming), two = keys(y.moves, incoming);
		for (const [k, p] of one) if (two.has(k)) { const r = row(title, named(labels, p.peer, p.name) + ' · первому ' + money(p.sum) + ', второму ' + money(two.get(k).sum), '', 'warn'); r.seek = p.peer; rows.push(r); }
	}
	const h = hourCounts(x.moves), g = hourCounts(y.moves), len = (v) => Math.sqrt(v.reduce((n, q) => n + q * q, 0));
	if (len(h) && len(g)) rows.push(row('Часы активности', 'совпадают на ' + Math.round((100 * h.reduce((n, q, i) => n + q * g[i], 0)) / (len(h) * len(g))) + '% (слабый признак: у многих они похожи)'));
	if (!rows.some((r) => r[3])) rows.unshift(row('Итог', 'общих контрагентов в прочитанной истории нет'));
	return rows;
}

// sources on the left, the wallet in the middle, recipients on the right; a deposit address leads on to the service's own wallet
function investigationCards(subject, book, coin, linked, labels, when) {
	const { moves, symbol, decimals } = mainMoves(book, coin), W = 320, STEP = 130;
	const money = (n) => units(n, decimals, 3) + ' ' + symbol;
	const from = totals(moves, true).slice(0, 8), to = totals(moves, false).slice(0, 8), high = Math.max(from.length, to.length, 1);
	const mid = ((high - 1) * STEP) / 2;
	const text = (p, extra) => (labelOf(labels, p.peer) ? '**' + labelOf(labels, p.peer) + '**\n\n' : p.name ? '**' + p.name.replace(/[^\p{L}\p{N} ._@-]+/gu, ' ').slice(0, 40) + '**\n\n' : '') + code(p.peer) + (extra || '');
	const cards = [{ text: '## ' + code(subject) + (labelOf(labels, subject) ? '\n\n' + labelOf(labels, subject) : '') + '\n\nПроверяемый кошелёк · ' + when, w: 400, x: 620, y: mid, color: '#c98b59', links: [] }];
	const at = new Map();
	const span = (p) => (p.n > 1 ? p.n + ' × ' : '') + money(p.sum);
	from.forEach((p, i) => { at.set(addressKey(p.peer), cards.length); cards[0].links.push({ from: cards.length, label: span(p) }); cards.push({ text: text(p), w: W, x: 0, y: i * STEP + ((high - from.length) * STEP) / 2, color: '', links: [] }); });
	const deposits = new Map((linked || []).map((d) => [addressKey(d.address), d]));
	let hot = -1;
	to.forEach((p, i) => {
		const d = deposits.get(addressKey(p.peer)), index = cards.length;
		cards.push({ text: text(p, d ? '\n\nдепозитный адрес' : ''), w: W, x: 1320, y: i * STEP + ((high - to.length) * STEP) / 2, color: d ? '#d6b43c' : '', links: [{ from: 0, label: span(p) }] });
		if (!d) return;
		if (hot < 0) { hot = cards.length; cards.push({ text: '**Общий кошелёк сервиса**\n\n' + code(d.hot), w: W, x: 1940, y: mid, color: '#7a5fd0', links: [] }); }
		cards[hot].links.push({ from: index, label: 'пересылает' });
		for (const s of d.senders.filter((x) => addressKey(x.peer) !== addressKey(subject)).slice(0, 4)) {
			const known = at.get(addressKey(s.peer));
			if (known !== undefined) { cards[index].links.push({ from: known, label: money(s.sum) }); continue; }
			at.set(addressKey(s.peer), cards.length);
			cards[index].links.push({ from: cards.length, label: money(s.sum) });
			cards.push({ text: text(s, '\n\nтот же депозит'), w: W, x: 620, y: high * STEP + 60 + (cards.length % 6) * STEP, color: '#d6b43c', links: [] });
		}
	});
	return cards.slice(0, 200);
}

// ---------------------------------------------------------------- following the names a wallet holds, two steps and no further
const NICK = /^[A-Za-z][A-Za-z0-9_]{3,31}$/;
const mentions = (text) => [...String(text || '').matchAll(/(?:@|t\.me\/)([A-Za-z][A-Za-z0-9_]{3,31})/g)].map((m) => m[1]);

// finds: {from, name, what, url, sure}. `sure` is what the blockchain itself says; the rest only shares a spelling
async function nameWalk(address, read) {
	const finds = [], nicks = new Map(), add = (from, name, what, url, sure) => finds.push({ from, name, what, url, sure: !!sure });
	const want = (nick, from) => { const k = nick.toLowerCase(); if (NICK.test(nick) && !nicks.has(k) && nicks.size < 6) nicks.set(k, { nick, from }); };
	for (const h of await read.names(address)) {
		const domain = /\.ton$/i.test(h);
		add('', domain ? h : '@' + h, domain ? 'домен кошелька' : 'имя Telegram на кошельке', domain ? tonLink(address) : 'https://t.me/' + enc(h), true);
		if (domain) { want(h.slice(0, -4), h); continue; }
		want(h, '@' + h);
		const page = await read.page(h);
		if (!page) continue;
		const about = page.about && !/^You can (contact|view)/i.test(page.about) ? clip(page.about, 200) : '';
		if (page.name || about) add('@' + h, page.name || '—', 'страница t.me/' + h + (about ? ' · «' + about + '»' : ''), 'https://t.me/' + enc(h));
		want(String(page.name || '').trim(), 'название страницы @' + h);
		for (const m of mentions(about)) want(m, 'описание @' + h);
	}
	for (const { nick, from } of nicks.values()) {
		for (const s of await read.sites(nick)) add(from, s.site + ' · ' + nick, 'возможный профиль', s.url);
		const git = await read.github(nick);
		for (const [what, value] of git) add('GitHub · ' + nick, value, 'из профиля GitHub: ' + what, /^https?:/i.test(value) ? value : '');
	}
	return { finds, nicks: [...nicks.values()] };
}

const liveNames = {
	async names(address) {
		const a = enc(address), nfts = await tonGet('accounts/' + a + '/nfts?limit=200&indirect_ownership=true'), back = await tonGet('accounts/' + a + '/dns/backresolve');
		const all = walletNames((nfts.json && nfts.json.nft_items) || []);
		for (const d of (back.json && back.json.domains) || []) all.push(d.replace(/\.t\.me$/i, ''));
		return [...new Set(all)].slice(0, 5);
	},
	async page(user) {
		const r = await get('https://t.me/' + enc(user), { Accept: 'text/html' }).catch(() => null);
		return r && r.status === 200 ? telegramPage(r.text) : null;
	},
	sites: async (nick) => (await pool(SITES.filter((s) => s.n !== 'Telegram'), 8, (s) => checkSite(s, nick))).filter((r) => r.state === 'yes'),
	async github(nick) {
		const r = await get('https://api.github.com/users/' + enc(nick)).catch(() => null), j = r && r.status === 200 && r.json;
		return j ? [['сайт', j.blog], ['Twitter', j.twitter_username && '@' + j.twitter_username], ['о себе', j.bio], ['место', j.location]].filter((x) => x[1]).map(([k, v]) => [k, clip(v, 200)]) : [];
	},
};

function nameRows(walk) {
	const rows = walk.finds.map((f) => row(f.sure ? 'В блокчейне' : 'Возможно', f.name + ' · ' + f.what + (f.from ? ' (нашлось через ' + f.from + ')' : ''), f.url, f.sure ? undefined : 'warn'));
	if (!rows.length) return [row('Итог', 'на кошельке нет открытых имён Telegram и доменов: идти не от чего')];
	rows.push(row('Что это значит', 'Совпадение ника не доказывает, что это тот же человек. Доказаны только строки «В блокчейне»'));
	return rows;
}

function nameCards(address, walk, when) {
	const cards = [{ text: '## ' + code(address) + '\n\nИмена кошелька · ' + when, w: 400, x: 0, y: 0, color: '#c98b59', links: [] }];
	const at = new Map(), rows = [0, 0, 0];
	for (const f of walk.finds.slice(0, 60)) {
		// the column says how far from the wallet the find is
		const owner = f.from ? [...at.entries()].find(([k]) => f.from.includes(k)) : null, depth = !f.from ? 0 : owner && owner[1].depth === 0 ? 1 : 2;
		if (!at.has(f.name)) at.set(f.name, { i: cards.length, depth });
		cards.push({ text: '**' + f.name.replace(/[^\p{L}\p{N} ._@·:\/-]+/gu, ' ').slice(0, 80) + '**\n\n' + code(f.what), w: 320, x: 520 + depth * 440, y: rows[depth]++ * 150, color: f.sure ? '' : '#d6b43c', links: [{ from: owner ? owner[1].i : 0, label: f.sure ? '' : 'возможно' }] });
	}
	return cards;
}

// ---------------------------------------------------------------- what stays after the tab is closed: history, cases, labels, watched wallets
const FRESH = 10 * 60 * 1000, KEEP = 200;
const packRows = (rows) => rows.map((r) => ({ r: [r[0], r[1], r[2] || null, r[3] || null], seek: r.seek, peer: r.peer, media: r.media }));
const unpackRows = (list) => list.map((p) => {
	const r = row(p.r[0], p.r[1], p.r[2] || '', p.r[3] || undefined);
	for (const k of ['seek', 'peer', 'media']) if (p[k]) r[k] = p[k];
	return r;
});
const stamp = (at) => new Date(at).toLocaleString('ru-RU');
async function sha256(text) {
	const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
	return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

class Memory {
	constructor(plugin) {
		this.plugin = plugin;
		this.path = (plugin.manifest && plugin.manifest.dir ? plugin.manifest.dir : '.basalt/plugins/basalt-osint') + '/history.json';
		this.data = { entries: [], results: {}, labels: {}, cases: {}, watch: {} };
		this.timer = null;
	}
	async load() {
		try { if (await this.plugin.app.vault.adapter.exists(this.path)) Object.assign(this.data, JSON.parse(await this.plugin.app.vault.adapter.read(this.path))); }
		catch (e) { new Notice('OSINT: история не прочиталась — ' + e.message, 7000); this.broken = true; }
	}
	async flush() {
		clearTimeout(this.timer); this.timer = null;
		// a file that could not be read is not written over
		if (!this.broken) await this.plugin.app.vault.adapter.write(this.path, JSON.stringify(this.data));
	}
	save() { if (!this.timer) this.timer = setTimeout(() => this.flush().catch((e) => console.error('[osint] history', e)), 800); }
	get keeps() { return this.plugin.data.history !== false; }
	entry(key) { return this.data.entries.find((e) => e.key === key); }
	record(entity) {
		if (!this.keeps || entity.type === 'photo') return;
		const old = this.entry(entity.key);
		if (old) { old.at = Date.now(); this.data.entries.splice(this.data.entries.indexOf(old), 1); this.data.entries.push(old); }
		else this.data.entries.push({ key: entity.key, type: entity.type, value: entity.value, raw: entity.raw, parent: entity.parent ? entity.parent.key : '', at: Date.now() });
		// the oldest ones go first, but not those that belong to a case
		const held = new Set(Object.values(this.data.cases).flatMap((c) => c.keys));
		while (this.data.entries.length > KEEP) {
			const i = this.data.entries.findIndex((e) => !held.has(e.key));
			if (i < 0) break;
			delete this.data.results[this.data.entries[i].key]; this.data.entries.splice(i, 1);
		}
		this.save();
	}
	result(key, id) { const r = (this.data.results[key] || {})[id]; return r ? { at: r.at, rows: unpackRows(r.rows), title: r.title, source: r.source } : null; }
	put(key, check, rows) {
		if (!this.keeps || !this.entry(key)) return;
		(this.data.results[key] = this.data.results[key] || {})[check.id] = { at: Date.now(), title: check.title, source: check.source, rows: packRows(rows) };
		this.save();
	}
	label(address, text) {
		const k = addressKey(address);
		if (text) this.data.labels[k] = text; else delete this.data.labels[k];
		this.save();
	}
	known() { return this.data.entries.filter((e) => e.type === 'crypto').map((e) => e.value); }
	addToCase(name, keys) {
		const c = this.data.cases[name] || (this.data.cases[name] = { made: Date.now(), keys: [], note: '' });
		for (const k of keys) if (!c.keys.includes(k)) c.keys.push(k);
		this.save();
	}
	async wipe() {
		const held = new Set(Object.values(this.data.cases).flatMap((c) => c.keys));
		this.data.entries = this.data.entries.filter((e) => held.has(e.key));
		for (const k of Object.keys(this.data.results)) if (!held.has(k)) delete this.data.results[k];
		await this.flush();
	}
}

async function writeFile(app, folder, name, text) {
	await ensureFolder(app, folder);
	const path = folder + '/' + name, file = app.vault.getAbstractFileByPath(path);
	if (file) await app.vault.modify(file, text); else await app.vault.create(path, text);
	return path;
}

// a case on disk: everything found with its source and time, the transfers in order, and a draft of a complaint
async function exportCase(plugin, name, raw) {
	const memory = plugin.memory, app = plugin.app, c = memory.data.cases[name];
	const folder = 'OSINT/Дела/' + fileName(name), now = Date.now(), evidence = [], parts = ['# Дело: ' + code(name), '', 'Собрано ' + stamp(now) + '.'], transfers = [], wallets = [];
	for (const key of c.keys) {
		const e = memory.entry(key);
		if (!e) continue;
		parts.push('', '## ' + KINDS[e.type].label + ': ' + code(e.value));
		for (const [id, r] of Object.entries(memory.data.results[key] || {})) {
			const s = { title: r.title, source: r.source + ' · получено ' + stamp(r.at), rows: unpackRows(r.rows) };
			parts.push('', sectionMarkdown(s, '###'));
			evidence.push({ subject: e.value, check: id, title: r.title, source: r.source, at: new Date(r.at).toISOString(), rows: r.rows.map((x) => x.r) });
		}
		if (e.type !== 'crypto' || !COIN_OF[coinOf(e.value)]) continue;
		const coin = coinOf(e.value);
		wallets.push(e.value);
		if (raw) RAW = [];
		try {
			const book = await ledger(coin, e.value, {}), m = mainMoves(book, coin);
			for (const x of m.moves) transfers.push({ wallet: e.value, time: x.time, in: x.in, peer: x.peer, name: x.name, sum: units(x.amount, m.decimals, 6) + ' ' + m.symbol, url: x.url });
			if (RAW) await writeFile(app, folder + '/сырые ответы', fileName(e.value) + '.json', JSON.stringify(RAW, null, 1));
		} catch (err) { parts.push('', 'История переводов не получена: ' + code(err.message)); }
		finally { RAW = null; }
	}
	transfers.sort((a, b) => a.time - b.time);
	const json = JSON.stringify({ case: name, made: new Date(now).toISOString(), evidence, transfers }, null, 1);
	await writeFile(app, folder, 'Доказательства.json', json);
	parts.push('', '---', '', 'Контрольная сумма файла «Доказательства.json» (SHA-256): ' + code(await sha256(json)));
	const summary = await writeFile(app, folder, 'Сводка.md', parts.join('\n') + '\n');
	await writeFile(app, folder, 'Заявление.md', complaint(name, wallets, transfers, memory.data.labels, now));
	return summary;
}

function complaint(name, wallets, transfers, labels, now) {
	const lines = transfers.slice(-150).map((t) => '| ' + day(t.time) + ' | ' + code(t.wallet) + ' | ' + (t.in ? 'получил от' : 'отправил') + ' | ' + code(named(labels, t.peer, t.name)) + ' | ' + t.sum + ' | ' + (safeLink(t.url) ? '<' + t.url + '>' : '') + ' |');
	return ['# Заявление (черновик): ' + code(name), '', 'Кому: ______', 'От кого: ______ (ФИО, контакты)', '', '## Что произошло', '', '______ (когда, кто связался, что обещали, сколько и куда вы перевели)', '',
		'## Кошельки по делу', '', ...wallets.map((w) => '- ' + code(w) + (labelOf(labels, w) ? ' — ' + labelOf(labels, w) : '')), '',
		'## Установлено по открытым данным блокчейна', '', 'Время в UTC. Каждую строку можно проверить по ссылке.' + (transfers.length > 150 ? ' Показаны последние 150 из ' + transfers.length + ', все — в файле «Доказательства.json».' : ''), '',
		'| Время | Кошелёк | Действие | С кем | Сумма | Транзакция |', '|---|---|---|---|---|---|', ...lines, '',
		'## Предположения (не доказаны)', '', '______ (например: кошельки принадлежат одному лицу, потому что пополняют один депозитный адрес)', '',
		'## Прошу', '', 'Запросить у сервиса, которому принадлежат депозитные адреса, сведения о клиенте и приостановить вывод средств.', '', 'Дата: ' + stamp(now) + '    Подпись: ______', ''].join('\n');
}

// ---------------------------------------------------------------- windows
class AskModal extends Modal {
	constructor(app, title, hint, value_, done) { super(app); Object.assign(this, { title_: title, hint, value_, done }); }
	onOpen() {
		this.modalEl.addClass('bos-save'); this.titleEl.setText(this.title_);
		const c = this.contentEl;
		c.createDiv({ text: this.hint, cls: 'bos-muted' });
		const input = c.createDiv({ cls: 'bos-field' }).createEl('input', { type: 'text', value: this.value_ || '', attr: { spellcheck: 'false' } });
		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		const run = async () => { this.close(); try { await this.done(input.value.trim()); } catch (e) { new Notice('OSINT: ' + e.message, 7000); } };
		button(foot, '', 'Отмена').addEventListener('click', () => this.close());
		button(foot, 'lucide-check', 'Готово', 'mod-cta').addEventListener('click', run);
		input.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
		input.focus();
	}
	onClose() { this.contentEl.empty(); }
}

class HistoryModal extends Modal {
	constructor(view) { super(view.app); this.view = view; }
	onOpen() {
		const memory = this.view.plugin.memory, c = this.contentEl, picked = new Set();
		this.modalEl.addClass('bos-save'); this.titleEl.setText('История поиска');
		if (!memory.data.entries.length) c.createDiv({ text: 'Пока пусто.', cls: 'bos-muted' });
		const list = c.createDiv({ cls: 'bos-parts' });
		for (const e of [...memory.data.entries].reverse()) {
			const line = list.createDiv({ cls: 'bos-query' });
			const label = line.createEl('label', { cls: 'bos-check' }), box = label.createEl('input', { type: 'checkbox' });
			label.createSpan({ text: KINDS[e.type].label + ': ' + short(e.value) + (labelOf(memory.data.labels, e.value) ? ' · ' + labelOf(memory.data.labels, e.value) : '') + ' · ' + stamp(e.at) });
			box.addEventListener('change', () => { if (box.checked) picked.add(e.key); else picked.delete(e.key); });
			tool(line, 'lucide-rotate-ccw', 'Восстановить', () => { this.close(); this.view.restore([e]); });
		}
		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		button(foot, 'lucide-trash-2', 'Удалить историю').addEventListener('click', async () => { await memory.wipe(); this.close(); new Notice('История удалена. То, что лежит в делах, осталось'); });
		button(foot, 'lucide-folder-plus', 'Отмеченное в дело', 'mod-cta').addEventListener('click', () => {
			if (!picked.size) { new Notice('Отметьте, что положить в дело'); return; }
			this.close();
			new AskModal(this.app, 'В дело', 'Название дела (новое или существующее)', Object.keys(memory.data.cases)[0], (n) => { if (n) { memory.addToCase(n, [...picked]); new Notice('Добавлено в дело «' + n + '»'); } }).open();
		});
	}
	onClose() { this.contentEl.empty(); }
}

class CasesModal extends Modal {
	constructor(view) { super(view.app); this.view = view; }
	onOpen() {
		const memory = this.view.plugin.memory, c = this.contentEl;
		this.modalEl.addClass('bos-save'); this.titleEl.setText('Дела');
		const draw = () => {
			c.empty();
			const names = Object.keys(memory.data.cases);
			if (!names.length) c.createDiv({ text: 'Дел пока нет. Нажмите «В дело» у проверенного или отметьте записи в истории.', cls: 'bos-muted' });
			for (const name of names) {
				const line = c.createDiv({ cls: 'bos-query' });
				line.createDiv({ text: name + ' · объектов: ' + memory.data.cases[name].keys.length, cls: 'bos-query-text' });
				const acts = line.createDiv({ cls: 'bos-engines' });
				const collect = async (raw) => {
					this.close(); new Notice('OSINT: собираю дело «' + name + '»…', 4000);
					try { const path = await exportCase(this.view.plugin, name, raw); savedNotice(this.app, path); } catch (e) { new Notice('Дело не собрано: ' + e.message, 7000); }
				};
				button(acts, 'lucide-package', 'Собрать').addEventListener('click', () => collect(false));
				button(acts, 'lucide-archive', 'С сырыми ответами').addEventListener('click', () => collect(true));
				button(acts, 'lucide-rotate-ccw', 'Открыть').addEventListener('click', () => { this.close(); this.view.restore(memory.data.cases[name].keys.map((k) => memory.entry(k)).filter(Boolean)); });
				tool(acts, 'lucide-x', 'Удалить дело (файлы в папке останутся)', () => { delete memory.data.cases[name]; memory.save(); draw(); });
			}
		};
		draw();
	}
	onClose() { this.contentEl.empty(); }
}

class WatchModal extends Modal {
	constructor(view) { super(view.app); this.view = view; }
	onOpen() {
		const memory = this.view.plugin.memory, c = this.contentEl;
		this.modalEl.addClass('bos-save'); this.titleEl.setText('Слежение за кошельками');
		const list = c.createDiv({ cls: 'bos-parts' }), found = c.createDiv();
		const draw = () => {
			list.empty();
			const all = Object.entries(memory.data.watch);
			if (!all.length) list.createDiv({ text: 'Список пуст. Нажмите «Следить» у кошелька.', cls: 'bos-muted' });
			for (const [address, w] of all) {
				const line = list.createDiv({ cls: 'bos-query' });
				line.createDiv({ text: (labelOf(memory.data.labels, address) || short(address)) + ' · проверен ' + stamp(w.checked), cls: 'bos-query-text' });
				tool(line, 'lucide-x', 'Не следить', () => { delete memory.data.watch[address]; memory.save(); draw(); });
			}
		};
		draw();
		const go = button(c.createDiv({ cls: 'bos-foot-buttons' }), 'lucide-refresh-cw', 'Проверить новое', 'mod-cta');
		go.addEventListener('click', async () => {
			go.disabled = true; found.empty();
			for (const [address, w] of Object.entries(memory.data.watch)) {
				const coin = coinOf(address);
				found.createDiv({ text: labelOf(memory.data.labels, address) || short(address), cls: 'bos-sub' });
				try {
					const m = mainMoves(await ledger(coin, address, {}), coin), fresh = m.moves.filter((x) => x.time > w.seen).reverse();
					if (!fresh.length) found.createDiv({ text: 'Нового нет.', cls: 'bos-muted' });
					for (const x of fresh.slice(0, 20)) found.createDiv({ text: day(x.time) + (x.in ? ' ← ' : ' → ') + units(x.amount, m.decimals, 4) + ' ' + m.symbol + ' · ' + named(memory.data.labels, short(x.peer), x.name) });
					if (fresh.length > 20) found.createDiv({ text: 'и ещё ' + (fresh.length - 20), cls: 'bos-muted' });
					if (fresh.length) w.seen = fresh[0].time;
					w.checked = Date.now(); memory.save();
				} catch (e) { found.createDiv({ text: 'Не получено: ' + e.message, cls: 'bos-err' }); }
			}
			go.disabled = false; draw();
		});
	}
	onClose() { this.contentEl.empty(); }
}

// ---------------------------------------------------------------- the tab: panes of glass over a soft light
// Nothing is pinned to the edges. On top float the subjects already looked up and the search line; under them the
// subject's own pane on the left and its findings as tiles on the right; at the bottom a dock switches between themes.
// A subject is fetched once; coming back to it is instant.
const TABS = {
	domain: [['net', 'Сеть', ['dns', 'host', 'neighbours']], ['mail', 'Почта и DNS', ['mail', 'dnssec', 'services']], ['names', 'Имена', ['subs', 'dnsbrute', 'lookalike']], ['history', 'Репутация и история', ['rdap', 'standing', 'threat', 'urlscan', 'wayback']], ['site', 'Сайт', []], ['audit', 'Аудит', []]],
	ip: [['place', 'Где и чьё', ['geo', 'ptr', 'net', 'routing']], ['surface', 'Порты и соседи', ['ports', 'epss', 'neighbours']], ['rep', 'Репутация', ['bl', 'tor']]],
	email: [['main', 'Почта и утечки', ['maildomain', 'breaches']], ['who', 'Профили', ['gravatar', 'ghmail']]],
	user: [['acc', 'Аккаунты', ['accounts', 'byhand']], ['prof', 'Профили', ['ghuser', 'keybase', 'sshkeys']]],
	crypto: [['wallet', 'Кошелёк', ['brief', 'wallet', 'account', 'safety']], ['trace', 'Цепочка денег', []], ['peers', 'С кем переводы', ['peers', 'linked']], ['ops', 'Операции', ['flow', 'hours', 'history']], ['assets', 'Подарки и токены', ['nfts', 'tokens', 'btc']]],
	tx: [['main', 'Операция', ['tx']]],
	gift: [['gift', 'Подарок', ['gift', 'giftlinks']], ['owner', 'Владелец', ['giftowner']]],
	phone: [['main', 'Номер', ['phone', 'phonelinks']]],
	text: [],
	photo: [['main', 'Метаданные', []]],
};
// what the summary shows from each kind of subject: [check, how many rows]
const KEY_FACTS = { domain: [['rdap', 4], ['dns', 3], ['standing', 1]], ip: [['geo', 4], ['ptr', 1], ['ports', 2]], email: [['maildomain', 2], ['breaches', 1]], user: [['ghuser', 4]], crypto: [['account', 5], ['wallet', 1]], tx: [['tx', 6]], gift: [['gift', 6], ['giftowner', 3]], phone: [['phone', 5]], text: [], photo: [] };
const START = ['crypto', 'gift', 'tx', 'user', 'email', 'phone', 'domain', 'ip', 'photo'];
const DOCK_ICONS = { summary: 'lucide-sparkles', net: 'lucide-network', mail: 'lucide-mail', names: 'lucide-signature', history: 'lucide-history', site: 'lucide-activity', audit: 'lucide-shield-check', place: 'lucide-map-pin', surface: 'lucide-server', rep: 'lucide-shield-alert', main: 'lucide-list', who: 'lucide-contact', acc: 'lucide-users', prof: 'lucide-id-card', wallet: 'lucide-wallet', trace: 'lucide-route', peers: 'lucide-arrow-left-right', ops: 'lucide-list-ordered', assets: 'lucide-gift', gift: 'lucide-gift', owner: 'lucide-user-round', search: 'lucide-search' };
// tiles that need the whole width
const QUICK = new Set(['brief', 'account', 'wallet', 'dns', 'rdap', 'geo', 'ptr', 'maildomain', 'breaches', 'accounts', 'ghuser', 'phone', 'tx', 'gift']);
const WIDE = new Set(['gallery', 'peers', 'timeline', 'accounts', 'gift', 'names']);
const trimmed = (s, n) => (s.length > n ? s.slice(0, Math.ceil(n / 2)) + '…' + s.slice(-Math.floor(n / 2) + 1) : s);

class OsintView extends ItemView {
	constructor(leaf, plugin) { super(leaf); this.plugin = plugin; }
	getViewType() { return VIEW; }
	getDisplayText() { return 'OSINT'; }
	getIcon() { return 'lucide-radar'; }

	async onOpen() {
		this.entities = new Map(); this.current = null; this.allowed = new Set(); this.history_ = []; this.origin = null;
		const el = this.contentEl; el.empty(); el.addClass('bos');
		const root = this.root_ = el.createDiv({ cls: 'bx' });
		// behind a gift stands its own picture, blurred
		this.wall = root.createDiv({ cls: 'bx-sky', attr: { 'aria-hidden': 'true' } }).createDiv({ cls: 'bx-wall' });

		const top = root.createDiv({ cls: 'bx-top' });
		const left = top.createDiv({ cls: 'bx-glass bx-round' });
		this.backButton = tool(left, 'lucide-arrow-left', 'Назад', () => this.back());
		tool(left, 'lucide-plus', 'Новый поиск', () => this.home());
		this.trailBar = top.createDiv({ cls: 'bx-trail', attr: { role: 'list', 'aria-label': 'Что уже проверено' } });
		const right = top.createDiv({ cls: 'bx-glass bx-round' });
		this.searchButton = tool(right, 'lucide-search', 'Искать другое', () => this.openSearch());
		tool(right, 'lucide-image', 'Метаданные фото', () => this.picker.click());
		tool(right, 'lucide-file-up', 'Импорт отчёта OSINT (.txt)', () => new ImportModal(this.plugin).open());
		tool(right, 'lucide-history', 'История поиска', () => new HistoryModal(this).open());
		tool(right, 'lucide-folder', 'Дела', () => new CasesModal(this).open());
		tool(right, 'lucide-eye', 'Слежение', () => new WatchModal(this).open());
		this.clearButton = tool(right, 'lucide-eraser', 'Очистить экран (история останется)', () => this.clearCase());

		this.stage = root.createDiv({ cls: 'bx-stage' });

		// one search line: in the middle of an empty screen, or dropped down over a subject
		this.shade = root.createDiv({ cls: 'bx-shade' });
		const spot = this.spot = root.createDiv({ cls: 'bx-spot' });
		const box = spot.createDiv({ cls: 'bx-glass bx-search' });
		icon(box, 'lucide-search', 'bx-lens');
		this.input = box.createEl('input', { type: 'text', attr: { placeholder: 'Вставьте что угодно', spellcheck: 'false', 'aria-label': 'Что искать' } });
		this.kind = box.createSpan({ cls: 'bos-kind' });
		tool(box, 'lucide-clipboard-paste', 'Вставить из буфера и найти', () => this.paste());
		this.go = button(box, 'lucide-arrow-right', '', 'bx-go');
		this.go.setAttribute('aria-label', 'Найти');
		const kinds = spot.createDiv({ cls: 'bx-kinds' });
		for (const key of START) {
			const k = KINDS[key], b = kinds.createEl('button', { cls: 'bx-glass bx-kind is-' + key, attr: { title: k.what } });
			icon(b, k.icon);
			b.createSpan({ text: key === 'domain' ? 'Сайт' : key === 'gift' ? 'Подарок' : k.label });
			b.addEventListener('click', () => {
				if (key === 'photo') { this.picker.click(); return; }
				this.input.setAttribute('placeholder', k.example);
				this.input.focus();
			});
		}
		this.picker = el.createEl('input', { type: 'file', attr: { accept: 'image/*' } });
		this.picker.hide();

		this.input.addEventListener('input', () => this.showKind());
		this.input.addEventListener('keydown', (e) => {
			if (e.key === 'Enter') this.search();
			else if (e.key === 'Escape' && this.current) { e.stopPropagation(); this.closeSearch(); }
		});
		this.go.addEventListener('click', () => this.search());
		this.shade.addEventListener('click', () => this.closeSearch());
		this.picker.addEventListener('change', () => { const f = this.picker.files[0]; this.picker.value = ''; if (f) this.photo(f); });
		el.addEventListener('dragover', (e) => { e.preventDefault(); e.stopPropagation(); });
		el.addEventListener('drop', (e) => { e.preventDefault(); e.stopPropagation(); const f = e.dataTransfer && e.dataTransfer.files[0]; if (!f) return; if (f.type === 'text/plain' || f.name.endsWith('.txt')) this.importTxt(f); else this.photo(f); });
		// Ctrl+V with a picture or a copied picture file, wherever the focus is while this tab is the open one
		const onPaste = (e) => {
			if (!el.isConnected || !this.app.workspace.activeLeaf || this.app.workspace.activeLeaf.view !== this) return;
			if (e.target && e.target.closest && e.target.closest('.modal-container')) return;
			const file = pastedPicture(e.clipboardData);
			if (!file) return;
			e.preventDefault(); e.stopPropagation(); this.photo(file);
		};
		document.addEventListener('paste', onPaste, true);
		this.register(() => document.removeEventListener('paste', onPaste, true));
		this.home();
		// what was looked up last time comes back as it was, without asking anybody again
		if (this.plugin.memory.keeps && this.plugin.memory.data.entries.length) { this.restore(this.plugin.memory.data.entries.slice(-12)); this.home(); }
	}

	async onClose() { for (const e of this.entities.values()) this.forget(e); }
	forget(e) { e.alive = false; if (e.blob) { URL.revokeObjectURL(e.blob); e.blob = ''; } if (e.trace && e.trace.trail) e.trace.trail.stopped = true; }

	restore(entries) {
		let last = null;
		for (const e of entries) {
			let entity = this.entities.get(e.key);
			if (!entity) entity = this.make(e.key, e.raw, { type: e.type, value: e.value }, this.entities.get(e.parent) || null, true);
			last = entity;
		}
		if (last) this.show(last);
	}
	context() { return { keys: this.plugin.data.keys, labels: this.plugin.memory.data.labels, known: this.plugin.memory.known() }; }
	showKind() {
		const { type } = detect(this.input.value);
		this.kind.setText(type === 'empty' ? '' : KINDS[type].label);
	}
	openSearch() {
		this.root_.addClass('is-searching');
		this.input.value = ''; this.showKind(); this.input.focus();
	}
	closeSearch() { this.root_.removeClass('is-searching'); if (this.current) { this.input.value = this.current.raw; this.showKind(); } }
	async paste() {
		const file = pastedPicture(null);
		if (file) { this.photo(file); return; }
		let text = ''; try { text = (await navigator.clipboard.readText()).trim(); } catch (e) { /* no access */ }
		if (!text || text.length > 300 || /\n/.test(text)) { new Notice('В буфере нет одной строки, которую можно проверить'); return; }
		this.input.value = text; this.showKind(); this.search();
	}

	// ---------- moving around the case ----------
	// a new search typed by hand starts its own branch of the case
	search() { const raw = this.input.value.trim(); if (raw) this.visit(raw, null, null); }
	// following something that was found: it goes under the subject it was found in
	lookup(text, from) {
		const parent = from === undefined ? this.current : from;
		const origin = this.origin || (parent && parent.origin) || null;
		this.origin = null;
		this.visit(String(text).trim(), parent, origin);
	}
	visit(raw, parent, origin) {
		const found = detect(raw);
		if (found.type === 'empty') return;
		const key = found.type + ':' + found.value;
		let entity = this.entities.get(key);
		if (!entity) entity = this.make(key, raw, found, parent);
		if (origin) { entity.origin = origin; this.showOrigin(entity); }
		this.show(entity);
	}
	show(entity) {
		if (this.current && this.current !== entity) this.history_.push(this.current.key);
		this.current = entity;
		this.root_.removeClass('is-home'); this.root_.removeClass('is-searching');
		for (const e of this.entities.values()) e.page.style.display = e === entity ? '' : 'none';
		this.input.value = entity.raw; this.showKind();
		this.backButton.disabled = false; this.searchButton.disabled = false;
		this.drawCase();
		this.fitTiles(entity);
		this.paint(entity);
	}
	paint(entity) {
		const url = entity && entity.type === 'gift' && this.plugin.data.images !== false ? safeImage(entity.picture) : '';
		if (url) this.wall.style.backgroundImage = 'url("' + url.replace(/["\\\n]/g, encodeURIComponent) + '")';
		this.wall.toggleClass('is-on', !!url);
	}
	back() {
		let key;
		while ((key = this.history_.pop())) { const e = this.entities.get(key); if (e && e !== this.current) { this.current = null; this.show(e); return; } }
		this.home();
	}
	home() {
		this.current = null; this.history_ = []; this.input.value = ''; this.showKind();
		this.input.setAttribute('placeholder', 'Вставьте что угодно');
		this.backButton.disabled = true; this.searchButton.disabled = true;
		this.root_.addClass('is-home'); this.root_.removeClass('is-searching');
		for (const e of this.entities.values()) e.page.style.display = 'none';
		this.drawCase();
		this.paint(null);
		this.input.focus();
	}
	clearCase() {
		for (const e of this.entities.values()) { this.forget(e); e.page.remove(); }
		this.entities.clear(); this.home();
	}
	drop(entity) {
		const parent = entity.parent;
		for (const e of this.entities.values()) if (e.parent === entity) e.parent = parent;
		this.forget(entity); entity.page.remove(); this.entities.delete(entity.key);
		if (this.current === entity) { this.current = null; this.back(); } else this.drawCase();
	}
	// bubbles in the order of the investigation: a thing stands right after the one it was found in, joined to it by a dash
	drawCase() {
		this.trailBar.empty();
		this.clearButton.disabled = !this.entities.size;
		const all = [...this.entities.values()];
		let here = null;
		const walk = (parent) => {
			for (const e of all.filter((x) => x.parent === parent)) {
				if (parent) this.trailBar.createSpan({ cls: 'bx-link', attr: { 'aria-hidden': 'true' } });
				const bubble = this.trailBar.createDiv({ cls: 'bx-glass bx-bubble is-' + e.type + (e === this.current ? ' is-here' : '') + (parent ? '' : ' is-first') + (e.popped ? '' : ' is-new'), attr: { role: 'listitem' } });
				const open = bubble.createEl('button', { cls: 'bx-bubble-open', attr: { title: KINDS[e.type].label + ': ' + e.value + (e.parent ? ' (найдено в «' + trimmed(e.parent.value, 30) + '»)' : '') } });
				icon(open, KINDS[e.type].icon);
				open.createSpan({ text: trimmed(e.value, e === this.current ? 26 : 16), cls: 'bx-bubble-name' });
				open.createSpan({ cls: 'bos-dot ' + this.mood(e) });
				open.addEventListener('click', () => this.show(e));
				tool(bubble, 'lucide-x', 'Забыть', () => this.drop(e));
				if (e === this.current) here = bubble;
				e.popped = true;
				walk(e);
			}
		};
		walk(null);
		if (here && here.scrollIntoView && this.trailBar.scrollWidth > this.trailBar.clientWidth) this.trailBar.scrollLeft = here.offsetLeft - this.trailBar.clientWidth / 2;
	}
	mood(e) {
		if (e.done < e.total) return 'is-wait';
		const rows = [...e.sections.values()].flatMap((s) => s.data.rows);
		return rows.some((r) => r[3] === 'bad') ? 'is-bad' : rows.some((r) => r[3] === 'warn') ? 'is-warn' : 'is-good';
	}

	// ---------- one subject ----------
	make(key, raw, found, parent, restored) {
		const type = found.type, value_ = found.value;
		const entity = { key, raw, type, value: value_, parent: parent || null, origin: null, alive: true, sections: new Map(), total: 0, done: 0, tab: 'summary', tabs: new Map(), picture: '', restored: !!restored, ctx: this.context() };
		this.entities.set(key, entity);
		if (!restored) this.plugin.memory.record(entity);
		// the drawers of rows see the subject they draw for, not whatever happens to be open
		entity.face_ = { subject: value_, plugin: this.plugin, lookup: (t) => this.lookup(t, entity), graph: (rows) => this.graph(rows, entity), trailToBoard: (trail) => this.trailToBoard(trail, entity), saveRows: (title, source, rows) => this.saveRows(entity, title, source, rows) };

		const page = entity.page = this.stage.createDiv({ cls: 'bx-page is-' + type });
		const side = page.createDiv({ cls: 'bx-glass bx-id' });
		entity.avatar = side.createDiv({ cls: 'bos-subject-face bx-portrait' });
		icon(entity.avatar, KINDS[type].icon, 'bos-subject-icon');
		const words = side.createDiv({ cls: 'bx-id-words' });
		words.createDiv({ text: KINDS[type].label, cls: 'bx-eyebrow' });
		value(words, value_, 'bos-name');
		const live = side.createDiv({ cls: 'bx-live' });
		entity.meter = live.createDiv({ cls: 'bx-ring' });
		entity.state = live.createDiv({ cls: 'bos-muted' });
		entity.counts = side.createDiv({ cls: 'bx-counts' });
		const acts = side.createDiv({ cls: 'bx-acts' });
		entity.save = button(acts, 'lucide-save', 'Сохранить…', 'mod-cta');
		entity.save.disabled = true;
		entity.save.addEventListener('click', () => this.saveDialog(entity));
		entity.quick = button(acts, 'lucide-corner-down-right', 'Туда же');
		entity.quick.addEventListener('click', () => this.saveSame(entity));
		this.showQuick(entity);
		this.caseActs(entity, side.createDiv({ cls: 'bx-acts' }));
		entity.originBar = side.createDiv();

		entity.scroll = page.createDiv({ cls: 'bx-scroll' });
		entity.panes = entity.scroll.createDiv({ cls: 'bx-panes' });
		entity.bar = page.createDiv({ cls: 'bx-glass bx-dock', attr: { role: 'tablist', 'aria-label': 'Разделы' } });

		this.addTab(entity, 'summary', 'Сводка');
		entity.attention = entity.tabs.get('summary').pane.createDiv();
		entity.facts = entity.tabs.get('summary').pane.createDiv();
		entity.next = entity.tabs.get('summary').pane.createDiv();

		if (type === 'photo') return entity;
		if (type === 'ip' && isLocalIp(value_)) { entity.tabs.get('summary').pane.createDiv({ text: 'Это адрес локальной сети: в открытых реестрах о нём ничего нет, никуда он не отправлен.', cls: 'bx-glass bos-note' }); this.progress(entity); return entity; }

		const checks = checksFor(type, value_);
		const layout = TABS[type] || [];
		for (const [id, title] of layout) {
			const used = checks.some((c) => (layout.find((t) => t[0] === id)[2] || []).includes(c.id));
			if (used || id === 'site' || id === 'audit' || id === 'trace') this.addTab(entity, id, title);
		}
		if (type !== 'tx' && type !== 'gift') this.queryPane(entity);
		for (const c of checks) {
			const home = layout.find((t) => t[2].includes(c.id)) || layout[0];
			this.section(entity, entity.tabs.has(home[0]) ? home[0] : 'summary', c);
		}
		if (type === 'domain') { this.gate(entity, 'site'); this.gate(entity, 'audit'); }
		if (!checks.length) entity.tab = entity.tabs.has('search') ? 'search' : 'summary';
		this.pickTab(entity, entity.tab);
		this.progress(entity);
		return entity;
	}

	caseActs(entity, acts) {
		const memory = this.plugin.memory;
		const add = (icon_, text, run) => button(acts, icon_, text).addEventListener('click', run);
		add('lucide-folder-plus', 'В дело', () => new AskModal(this.app, 'В дело', 'Название дела (новое или существующее). Найденное из этого объекта пойдёт вместе с ним', Object.keys(memory.data.cases)[0], (name) => {
			if (!name) return;
			memory.record(entity);
			const keys = [entity.key], walk = (p) => { for (const e of this.entities.values()) if (e.parent === p) { keys.push(e.key); walk(e); } };
			walk(entity);
			memory.addToCase(name, keys);
			new Notice('Добавлено в дело «' + name + '»: ' + keys.length);
		}).open());
		if (entity.type !== 'crypto') return;
		const coin = coinOf(entity.value);
		add('lucide-tag', 'Метка', () => new AskModal(this.app, 'Метка адреса', 'Например: «касса», «мой», «мошенник». Пустое поле убирает метку', labelOf(memory.data.labels, entity.value), (text) => {
			memory.label(entity.value, text);
			new Notice(text ? 'Метка сохранена. Обновите раздел, чтобы увидеть её в нём' : 'Метка убрана');
		}).open());
		if (!COIN_OF[coin]) return;
		add('lucide-eye', 'Следить', () => { memory.data.watch[entity.value] = { seen: Math.floor(Date.now() / 1000), checked: Date.now() }; memory.save(); new Notice('Добавлено в слежение'); });
		add('lucide-git-compare', 'Сравнить', () => new AskModal(this.app, 'Сравнить кошельки', 'Адрес второго кошелька той же сети', '', async (other) => {
			const second = detect(other);
			if (second.type !== 'crypto' || coinOf(second.value) !== coin) throw new Error('нужен адрес той же сети');
			new Notice('OSINT: сравниваю…');
			const rows = compareRows(entity.value, await bookOf(entity.ctx, coin, entity.value), second.value, await ledger(coin, second.value, {}), coin, memory.data.labels);
			const c = { id: 'compare-' + second.value, title: 'Сравнение с ' + short(second.value), source: 'по истории переводов', run: async () => rows };
			memory.put(entity.key, c, rows);
			await this.section(entity, 'summary', c);
			this.pickTab(entity, 'summary');
		}).open());
		if (coin === 'TON') {
			const walk = button(acts, 'lucide-footprints', 'Пройти по именам');
			walk.addEventListener('click', async () => {
				walk.disabled = true;
				new Notice('OSINT: иду по именам кошелька, это может занять минуту…', 6000);
				try {
					const found = await nameWalk(entity.value, liveNames), rows = nameRows(found);
					const c = { id: 'names-walk', title: 'Путь по именам', source: 'TonAPI, t.me и сайты из проверки ника', run: async () => rows };
					memory.put(entity.key, c, rows);
					const old = entity.sections.get(c.title);
					if (old) { old.card.el.remove(); entity.sections.delete(c.title); const t = entity.tabs.get(old.tab); t.sections.splice(t.sections.indexOf(old), 1); entity.total--; entity.done--; }
					await this.section(entity, 'summary', c);
					this.pickTab(entity, 'summary');
					if (boardsReady() && found.finds.length) await window.__bsBoard.append(await this.newBoard('Имена ' + entity.value.slice(0, 16)), nameCards(entity.value, found, new Date().toLocaleString('ru-RU')), { layout: 'free' });
				} catch (e) { new Notice('Не получилось пройти по именам: ' + e.message, 7000); }
				walk.disabled = false;
			});
		}
		const graph = button(acts, 'lucide-workflow', 'Граф расследования');
		graph.addEventListener('click', async () => {
			if (!boardsReady()) { new Notice('Нужна более новая версия Basalt'); return; }
			graph.disabled = true;
			new Notice('OSINT: строю граф…');
			try {
				const book = await bookOf(entity.ctx, coin, entity.value), linked = coin === 'TON' ? await tonDeposits(entity.ctx, entity.value) : [];
				const path = await this.newBoard('Расследование ' + entity.value.slice(0, 16));
				await window.__bsBoard.append(path, investigationCards(entity.value, book, coin, linked, memory.data.labels, new Date().toLocaleString('ru-RU')), { layout: 'free' });
			} catch (e) { new Notice('Граф не создан: ' + e.message, 6000); }
			graph.disabled = false;
		});
	}

	addTab(entity, id, title) {
		const b = entity.bar.createEl('button', { cls: 'bx-dock-item', attr: { role: 'tab', 'aria-selected': 'false', title } });
		icon(b, DOCK_ICONS[id] || 'lucide-circle');
		b.createSpan({ text: title, cls: 'bx-dock-name' });
		const mark = b.createSpan({ cls: 'bos-tab-mark' });
		const pane = entity.panes.createDiv({ cls: 'bx-pane is-' + id, attr: { role: 'tabpanel' } });
		pane.style.display = 'none';
		b.addEventListener('click', () => this.pickTab(entity, id));
		entity.tabs.set(id, { button: b, mark, pane, sections: [] });
		if (id === 'summary') this.pickTab(entity, id);
	}
	pickTab(entity, id) {
		if (!entity.tabs.has(id)) id = 'summary';
		entity.tab = id;
		for (const [k, t] of entity.tabs) { t.pane.style.display = k === id ? '' : 'none'; t.button.toggleClass('is-on', k === id); t.button.setAttribute('aria-selected', String(k === id)); }
		// the chain reads the wallet's history only once somebody opens it
		const t = entity.tabs.get(id);
		if (id === 'trace' && !t.built) { t.built = true; drawTrailPanel(t.pane, entity, entity.face_); }
		if (entity.scroll) entity.scroll.scrollTop = 0;
		this.fitTiles(entity);
	}
	// a tall tile shows its beginning and a way to the rest: no tile pushes the others off the screen
	fitTiles(entity) {
		if (!entity || !entity.tabs.has(entity.tab)) return;
		window.requestAnimationFrame(() => {
			for (const s of entity.tabs.get(entity.tab).sections) {
				const { el, body, wide } = s.card;
				if (wide || !body.clientHeight || el.classList.contains('is-whole')) continue;
				const tall = body.scrollHeight > 400;
				el.classList.toggle('is-clipped', tall);
				if (tall && !s.card.more) {
					s.card.more = el.createEl('button', { cls: 'bx-more', text: 'Показать всё' });
					s.card.more.addEventListener('click', () => {
						const whole = el.classList.toggle('is-whole');
						el.classList.toggle('is-clipped', !whole);
						s.card.more.setText(whole ? 'Свернуть' : 'Показать всё');
					});
				}
			}
		});
	}

	// ---------- blocks of results ----------
	card(entity, tab, title, source, before, wide) {
		const pane = entity.tabs.get(tab).pane;
		const el = pane.createDiv({ cls: 'bx-glass bx-tile' + (wide ? ' is-wide' : '') });
		if (before) pane.insertBefore(el, before);
		const head = el.createDiv({ cls: 'bx-tile-head' });
		const name = head.createDiv({ cls: 'bx-tile-name' });
		const line = name.createDiv({ cls: 'bx-tile-line' });
		line.createSpan({ text: title, cls: 'bos-title' });
		const count = line.createSpan({ cls: 'bos-count' });
		name.createDiv({ text: source, cls: 'bos-src', attr: { title: source } });
		const tools = head.createDiv({ cls: 'bos-tools' });
		const body = el.createDiv({ cls: 'bos-body' });
		return { el, count, tools, body, wide: !!wide, more: null };
	}

	async section(entity, tab, c, before) {
		const card = this.card(entity, tab, c.title, c.source, before, WIDE.has(c.draw));
		const data = { title: c.title, source: c.source, rows: [], error: '', ready: false };
		const section = { id: c.id, tab, data, card, check: c };
		entity.sections.set(c.title, section);
		entity.tabs.get(tab).sections.push(section);
		entity.total++;
		const load = async (forced) => {
			const memory = this.plugin.memory, hit = forced ? null : memory.result(entity.key, c.id);
			const cached = hit && (entity.restored || Date.now() - hit.at < FRESH) ? hit : null;
			card.body.empty(); card.tools.empty(); card.count.setText('');
			const wait = card.body.createDiv({ cls: 'bos-wait', attr: { role: 'status', 'aria-label': 'Загружается' } });
			for (let i = 0; i < 3; i++) wait.createDiv();
			data.error = ''; data.rows = []; data.ready = false;
			card.el.classList.remove('is-clipped', 'is-whole'); if (card.more) { card.more.remove(); card.more = null; }
			this.progress(entity);
			let rows = [], error = '';
			if (cached) rows = cached.rows;
			else if (entity.restored && !forced) error = 'в прошлый раз не получено';
			else try { rows = await c.run(entity.value, entity.ctx); memory.put(entity.key, c, rows); } catch (e) { error = e.message || String(e); }
			if (!entity.alive) return false;
			data.rows = rows; data.error = error; data.ready = true;
			card.body.empty();
			if (error) {
				const line = card.body.createDiv({ cls: 'bos-fail' });
				line.createSpan({ text: 'Не получено: ' + error, cls: 'bos-err' });
				button(line, 'lucide-rotate-cw', 'Повторить').addEventListener('click', async () => { entity.done--; entity.ctx = this.context(); if (await load(true)) { entity.done++; this.progress(entity); } });
			} else if (!rows.length) { card.body.createDiv({ text: 'Ничего не найдено.', cls: 'bos-muted' }); card.el.classList.add('is-empty'); }
			else {
				const found = c.draw === 'accounts' ? rows.filter((r) => r[1] === STATE.yes).length : c.draw === 'names' ? rows.filter((r) => r[0] === 'Имя').length : rows.length;
				card.count.setText(String(found));
				tool(card.tools, 'lucide-copy', 'Скопировать всё', () => copy(rowsText(rows), c.title));
				(DRAW[c.draw] || drawRows)(card.body, rows, entity.face_);
				if (!entity.picture && this.plugin.data.images !== false) this.showFace(entity, pictureOf(rows));
			}
			tool(card.tools, 'lucide-save', 'Сохранить только этот раздел', () => this.saveDialog(entity, [data]));
			tool(card.tools, 'lucide-rotate-cw', cached ? 'Обновить (данные от ' + stamp(cached.at) + ')' : 'Обновить', async () => { entity.done--; entity.ctx = this.context(); if (await load(true)) { entity.done++; this.progress(entity); } });
			if (entity === this.current) this.fitTiles(entity);
			return true;
		};
		// quick mode: only the first look is taken at once, the rest wait for a press
		if (this.plugin.data.quick && !entity.restored && !QUICK.has(c.id) && !this.plugin.memory.result(entity.key, c.id)) {
			entity.total--;
			button(card.body, 'lucide-download', 'Загрузить').addEventListener('click', async () => { entity.total++; if (await load()) { entity.done++; this.progress(entity); } });
			return;
		}
		if (await load()) { entity.done++; this.progress(entity); }
	}

	showFace(entity, url) {
		if (!url) return;
		entity.picture = url;
		entity.avatar.empty();
		picture(entity.avatar, url, entity.value, 'bos-face', entity.face_);
		entity.page.addClass('has-picture');
		if (entity === this.current) this.paint(entity);
		if (entity.type === 'gift') tilt(entity.avatar);
	}

	// the two groups that touch the checked site wait for a button, each on its own tab
	gate(entity, which) {
		const v = entity.value, tab = entity.tabs.get(which), checks = which === 'site' ? CHECKS.visit : CHECKS.audit;
		const box = tab.pane.createDiv({ cls: 'bx-glass bos-gate-box' });
		icon(box, which === 'site' ? 'lucide-activity' : 'lucide-shield-check', 'bos-gate-icon');
		box.createDiv({ text: which === 'site' ? 'Проверка самого сайта' : 'Аудит безопасности', cls: 'bos-gate-title' });
		box.createDiv({ text: which === 'site' ? 'Обычный заход, как из браузера: ответ, защитные заголовки, сертификат, robots.txt и security.txt. Сайт увидит ваш IP.' : 'Открытые служебные файлы, ключи в JavaScript, CORS, методы и перехват поддоменов. Это десятки запросов, они видны в журналах сайта.', cls: 'bos-muted' });
		let ok = null;
		if (which === 'audit') {
			const label = box.createEl('label', { cls: 'bos-check' });
			ok = label.createEl('input', { type: 'checkbox' });
			label.createSpan({ text: 'Это мой сайт, или у меня есть разрешение владельца на проверку ' + v });
			ok.checked = this.allowed.has(v);
		}
		const run = button(box, '', which === 'site' ? 'Проверить сайт' : 'Запустить аудит', 'mod-cta');
		if (ok) { run.disabled = !ok.checked; ok.addEventListener('change', () => { if (ok.checked) this.allowed.add(v); else this.allowed.delete(v); run.disabled = !ok.checked; }); }
		run.addEventListener('click', () => {
			if (ok && !ok.checked) return;
			box.remove();
			for (const c of checks) this.section(entity, which, c);
		});
	}

	queryPane(entity) {
		this.addTab(entity, 'search', 'Поисковики');
		const card = this.card(entity, 'search', 'Поисковые запросы', 'открываются в браузере', null, true);
		for (const [name, q] of queries(entity.value, entity.type)) {
			const line = card.body.createDiv({ cls: 'bos-query' });
			const left = line.createDiv({ cls: 'bos-query-text' });
			left.createDiv({ text: name }); value(left, q, 'bos-q');
			const right = line.createDiv({ cls: 'bos-engines' });
			for (const [label, base] of ENGINES) link(right, label, base + enc(q), 'bos-chip is-link');
		}
	}

	// ---------- progress and the summary ----------
	progress(entity) {
		const list = [...entity.sections.values()], failed = list.filter((s) => s.data.error).length, left = entity.total - entity.done;
		entity.state.setText(!entity.total ? '' : left > 0 ? 'Получено ' + entity.done + ' из ' + entity.total : failed ? 'Готово, не ответили: ' + failed : 'Готово');
		entity.meter.style.setProperty('--done', String(entity.total ? Math.round((100 * entity.done) / entity.total) : 100));
		entity.meter.toggleClass('is-done', left <= 0);
		const flat = list.flatMap((s) => s.data.rows), bad = flat.filter((r) => r[3] === 'bad').length, warn = flat.filter((r) => r[3] === 'warn').length;
		entity.counts.empty();
		for (const [n, cls, label] of [[bad, 'is-bad', 'проблем'], [warn, 'is-warn', 'замечаний']]) {
			if (!n) continue;
			const b = entity.counts.createEl('button', { cls: 'bx-count ' + cls });
			b.createSpan({ text: String(n), cls: 'bx-count-n' });
			b.createSpan({ text: label });
			b.addEventListener('click', () => this.pickTab(entity, 'summary'));
		}
		for (const [id, tab] of entity.tabs) {
			if (id === 'summary') continue;
			const rows = tab.sections.flatMap((s) => s.data.rows), bad = rows.filter((r) => r[3] === 'bad').length, warn = rows.filter((r) => r[3] === 'warn').length;
			const waiting = tab.sections.some((s) => !s.data.ready);
			tab.mark.className = 'bos-tab-mark' + (waiting ? ' is-wait' : bad ? ' is-bad' : warn ? ' is-warn' : '');
			tab.mark.setText(waiting ? '' : bad || warn ? String(bad + warn) : '');
		}
		entity.save.disabled = !list.some((s) => s.data.ready);
		if (entity.back2board) entity.back2board.disabled = entity.save.disabled;
		this.drawSummary(entity);
		this.drawCase();
	}

	drawSummary(entity) {
		const list = [...entity.sections.values()];
		// what needs attention, the problems first; a press leads to the place
		const flagged = list.flatMap((s) => s.data.rows.filter((r) => r[3] === 'bad' || r[3] === 'warn').map((r) => ({ s, r }))).sort((a, b) => (a.r[3] === b.r[3] ? 0 : a.r[3] === 'bad' ? -1 : 1));
		entity.attention.empty();
		if (flagged.length) {
			const box = entity.attention.createDiv({ cls: 'bx-glass bos-block' });
			box.createDiv({ text: 'Требует внимания: ' + flagged.length, cls: 'bos-block-title' });
			for (const { s, r } of flagged.slice(0, 8)) {
				const line = box.createEl('button', { cls: 'bos-flag is-' + r[3] });
				line.createSpan({ cls: 'bos-dot is-' + r[3] });
				const words = line.createDiv({ cls: 'bos-flag-words' });
				words.createDiv({ text: r[1], cls: 'bos-flag-what' });
				words.createDiv({ text: s.data.title + ' · ' + trimmed(r[0], 22), cls: 'bos-flag-where' });
				line.addEventListener('click', () => { this.pickTab(entity, s.tab); s.card.el.scrollIntoView({ block: 'start' }); });
			}
			if (flagged.length > 8) box.createDiv({ text: 'и ещё ' + (flagged.length - 8) + ' во вкладках', cls: 'bos-muted' });
		}
		entity.facts.empty();
		const facts = [];
		for (const [id, n] of KEY_FACTS[entity.type] || []) {
			const s = list.find((x) => x.id === id);
			if (s) for (const r of s.data.rows.filter((x) => x[0] !== 'Служебная запись' && !(x.media && x.media.hero)).slice(0, n)) facts.push({ s, r });
		}
		const gift = list.find((s) => s.id === 'gift'), hero = gift && gift.data.rows.find((r) => r.media && r.media.hero);
		if (facts.length || hero) {
			const box = entity.facts.createDiv({ cls: 'bx-glass bos-block' });
			box.createDiv({ text: 'Главное', cls: 'bos-block-title' });
			const row_ = box.createDiv({ cls: hero ? 'bos-facts-with-picture' : '' });
			if (hero) picture(row_, hero.media.hero, entity.value, 'bos-summary-pic', entity.face_);
			const grid = row_.createDiv({ cls: 'bos-facts' });
			for (const { s, r } of facts) {
				const t = grid.createDiv({ cls: 'bos-fact' + (r[3] ? ' is-' + r[3] : '') });
				t.createDiv({ text: r[0], cls: 'bos-fact-name' });
				value(t, r[1].length > 140 ? r[1].slice(0, 140) + '…' : r[1]).setAttribute('title', s.data.title);
			}
		}
		const accounts = list.find((s) => s.id === 'accounts'), there = accounts ? accounts.data.rows.filter((r) => r[1] === STATE.yes) : [];
		if (there.length) {
			const box = entity.facts.createDiv({ cls: 'bx-glass bos-block' });
			box.createDiv({ text: 'Найден на сайтах: ' + there.length, cls: 'bos-block-title' });
			const chips = box.createDiv({ cls: 'bos-nexts' });
			for (const r of there.slice(0, 18)) link(chips, r[0], r[2], 'bos-next is-site');
			if (there.length > 18) chips.createEl('button', { cls: 'bos-next is-all', text: 'Ещё ' + (there.length - 18) }).addEventListener('click', () => this.pickTab(entity, accounts.tab));
		}
		if (entity.tabs.has('trace')) {
			const lead = entity.facts.createEl('button', { cls: 'bx-glass bos-lead' });
			icon(lead, 'lucide-route');
			const t = lead.createDiv();
			t.createDiv({ text: 'Проследить деньги', cls: 'bos-lead-title' });
			t.createDiv({ text: 'Куда ушли или откуда пришли, кошелёк за кошельком', cls: 'bos-muted' });
			icon(lead, 'lucide-arrow-right', 'bos-lead-go');
			lead.addEventListener('click', () => this.pickTab(entity, 'trace'));
		}
		entity.next.empty();
		const seen = new Map();
		for (const s of list) {
			if (s.id === 'lookalike' || s.id === 'neighbours' || s.id === 'byhand') continue;
			for (const r of s.data.rows) {
				if (seen.size >= 24) break;
				const found = pivotOf((r.peer && r.peer.address) || r.seek || (r[2] && /^https:\/\/t\.me\/nft\//.test(r[2]) ? r[2] : r[1].replace(/\.$/, '')), entity.value);
				if (found && !seen.has(found)) seen.set(found, s.data.title);
			}
		}
		if (seen.size) {
			const box = entity.next.createDiv({ cls: 'bx-glass bos-block' });
			box.createDiv({ text: 'Что проверить дальше', cls: 'bos-block-title' });
			const chips = box.createDiv({ cls: 'bos-nexts' });
			let shown = 0;
			for (const [found, from] of seen) {
				const f = detect(found), b = chips.createEl('button', { cls: 'bos-next' + (shown++ >= 10 && !entity.allNext ? ' is-later' : ''), attr: { title: KINDS[f.type].label + ' · из раздела «' + from + '»' } });
				icon(b, KINDS[f.type].icon, 'is-' + f.type);
				b.createSpan({ text: trimmed(found, 30) });
				b.addEventListener('click', () => this.lookup(found, entity));
			}
			if (seen.size > 10 && !entity.allNext) chips.createEl('button', { cls: 'bos-next is-all', text: 'Ещё ' + (seen.size - 10) }).addEventListener('click', () => { entity.allNext = true; this.drawSummary(entity); });
		}
		const came = entity.came || (entity.came = new Set());
		for (const box of entity.tabs.get('summary').pane.querySelectorAll('.bos-block, .bos-lead')) {
			const title = box.querySelector('.bos-block-title, .bos-lead-title');
			const name = title ? title.textContent.replace(/[:\d]+/g, '') : '';
			if (name && !came.has(name)) { came.add(name); box.addClass('is-new'); }
		}
		if (!flagged.length && !facts.length && !hero && !seen.size && entity.done < entity.total) { const w = entity.facts.createDiv({ cls: 'bx-glass bos-block' }).createDiv({ cls: 'bos-wait' }); for (let i = 0; i < 3; i++) w.createDiv(); }
	}

	// ---------- saving ----------
	data(entity, sections) {
		const list = sections || [...entity.sections.values()].map((s) => s.data).filter((d) => d.ready);
		return { subject: entity.value, kind: KINDS[entity.type].label, sections: list, picture: entity.picture || '' };
	}
	showQuick(entity) {
		const last = this.plugin.data.last;
		const ok = !!(last && last.target && this.app.vault.getAbstractFileByPath(last.target));
		if (ok) { entity.quick.show(); entity.quick.setAttribute('aria-label', 'Сразу сохранить всё: ' + destLabel(last)); entity.quick.setAttribute('title', destLabel(last)); } else entity.quick.hide();
	}
	saveDialog(entity, sections) {
		const d = this.data(entity, sections);
		if (d.sections.length) new SaveModal(this.plugin, d, () => { for (const e of this.entities.values()) this.showQuick(e); }).open();
	}
	saveRows(entity, title, source, rows) { this.saveDialog(entity, [{ title, source, rows, error: '', ready: true }]); }
	async saveSame(entity) {
		const last = this.plugin.data.last, d = this.data(entity);
		if (!last || !d.sections.length) return;
		try { const path = await deliver(this.app, Object.assign({}, last, { open: false, back: this.leaf }), d); savedNotice(this.app, path); } catch (e) { new Notice('Не сохранено: ' + e.message, 6000); }
	}
	async newBoard(name) {
		await ensureFolder(this.app, 'OSINT');
		const path = await freePath(this.app, 'OSINT', fileName(name), 'board');
		await this.app.vault.create(path, '{}');
		return path;
	}
	async graph(rows, entity) {
		const path = await this.newBoard('Связи ' + entity.value.slice(0, 20));
		await window.__bsBoard.append(path, graphCards(entity.value, rows, new Date().toLocaleString('ru-RU')), {});
	}
	async trailToBoard(trail, entity) {
		const path = await this.newBoard('Цепочка ' + entity.value.slice(0, 20));
		await window.__bsBoard.append(path, trailCards(trail, new Date().toLocaleString('ru-RU')), { layout: 'free' });
	}

	// opened from a card on a board: the result can go back to it in one press
	showOrigin(entity) {
		const o = entity.origin;
		entity.originBar.empty(); entity.back2board = null;
		if (!o || !boardsReady() || !this.app.vault.getAbstractFileByPath(o.path)) return;
		const line = entity.originBar.createDiv({ cls: 'bos-origin' });
		icon(line, 'lucide-layout-dashboard');
		line.createSpan({ text: 'Из карточки на доске «' + o.path.replace(/\.board$/, '').split('/').pop() + '»' });
		const back = entity.back2board = button(line, 'lucide-corner-up-left', 'Вернуть результат к карточке', 'mod-cta');
		back.disabled = entity.save.disabled;
		back.addEventListener('click', async () => {
			const d = this.data(entity);
			if (!d.sections.length) return;
			back.disabled = true;
			try { await deliver(this.app, { to: 'board', target: o.path, attachTo: o.id, open: true, folder: '', single: false }, d); } catch (e) { new Notice('Не добавлено: ' + e.message, 6000); }
			back.disabled = false;
		});
		tool(line, 'lucide-x', 'Забыть эту карточку', () => { entity.origin = null; entity.originBar.empty(); entity.back2board = null; });
	}

	async importTxt(file) {
		const text = await file.text();
		const data = sherlockToData(text);
		if (!data || !data.sections.length) { new Notice('Не удалось разобрать файл — проверьте формат', 5000); return; }
		new SaveModal(this.plugin, data, null).open();
	}

	async photo(file) {
		const key = 'photo:' + file.name + ':' + file.size + ':' + file.lastModified;
		let entity = this.entities.get(key);
		if (!entity) {
			entity = this.make(key, file.name, { type: 'photo', value: file.name }, null);
			entity.blob = URL.createObjectURL(file);
			entity.avatar.empty();
			const img = entity.avatar.createEl('img', { cls: 'bx-shot', attr: { alt: file.name, src: entity.blob } });
			const size = new Promise((done) => { img.addEventListener('load', () => done(img.naturalWidth + ' × ' + img.naturalHeight)); img.addEventListener('error', () => done('')); });
			this.addTab(entity, 'main', 'Метаданные');
			this.section(entity, 'main', check('exif', 'Метаданные фото', 'файл читается на этом компьютере', async () => photoRows(file.type, await file.arrayBuffer(), await size)));
			this.pickTab(entity, 'main');
		}
		this.show(entity);
	}
}

// a picture in the clipboard: a copied file keeps its metadata, so it is read from disk first
function pastedPicture(data) {
	const MIME = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp' };
	try {
		const raw = require('electron').clipboard.readBuffer('FileNameW');
		if (raw && raw.length > 2) {
			const fs = require('fs'), path = require('path'), from = raw.toString('ucs2').replace(/\0+$/, ''), type = MIME[path.extname(from).slice(1).toLowerCase()];
			if (type && fs.existsSync(from) && fs.statSync(from).size < 80 * 1048576) return new File([fs.readFileSync(from)], path.basename(from), { type, lastModified: fs.statSync(from).mtimeMs });
		}
	} catch (e) { /* no electron clipboard */ }
	const found = data && [...data.files].find((f) => /^image\//.test(f.type));
	if (found) return found.name === 'image.png' ? new File([found], 'Картинка из буфера ' + new Date().toLocaleTimeString('ru-RU').replace(/:/g, '-') + '.png', { type: found.type }) : found;
	if (data) return null;
	try {
		const shot = require('electron').clipboard.readImage();
		if (!shot.isEmpty()) return new File([shot.toPNG()], 'Картинка из буфера ' + new Date().toLocaleTimeString('ru-RU').replace(/:/g, '-') + '.png', { type: 'image/png' });
	} catch (e) { /* no electron clipboard */ }
	return null;
}
function photoRows(type, buf, pixels) {
	const rows = [['Формат', (type || 'неизвестен').replace('image/', '').toUpperCase()], ['Размер файла', Math.max(1, Math.round(buf.byteLength / 1024)) + ' КБ']];
	if (pixels) rows.push(['Пикселей', pixels]);
	const jpeg = buf.byteLength > 2 && new DataView(buf).getUint16(0) === 0xffd8;
	const shot = jpeg ? exif(buf) : [];
	return rows.concat(shot.length ? shot : [['Метаданные съёмки', jpeg ? 'в этом файле их нет' : 'не читаются: разбираются только файлы JPEG. У снимка экрана и картинки, скопированной с экрана или из чата, их обычно и нет']]);
}

// the gift leans after the pointer
function tilt(box) {
	if (box.dataset.tilt || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
	box.dataset.tilt = '1';
	box.addEventListener('pointermove', (e) => {
		const r = box.getBoundingClientRect(), x = (e.clientX - r.left) / r.width - 0.5, y = (e.clientY - r.top) / r.height - 0.5;
		box.style.setProperty('--ry', (x * 14).toFixed(1) + 'deg'); box.style.setProperty('--rx', (-y * 14).toFixed(1) + 'deg');
	});
	box.addEventListener('pointerleave', () => { box.style.setProperty('--ry', '0deg'); box.style.setProperty('--rx', '0deg'); });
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
		this.data = { keys: Object.assign({}, saved.keys), last: saved.last || null, images: saved.images !== false, history: saved.history !== false, quick: !!saved.quick };
		this.memory = new Memory(this);
		await this.memory.load();
		this.register(() => { if (this.memory.timer) this.memory.flush().catch(() => {}); });
		Object.assign(KEYS, this.data.keys);
		this.registerView(VIEW, (leaf) => new OsintView(leaf, this));
		registerApi(this);
		// "check in OSINT" on a selected board card that holds something to look up
		if (window.__bsBoardActions) this.register(window.__bsBoardActions.register(VIEW, {
			id: 'check', title: 'Проверить в OSINT', icon: 'lucide-radar',
			when: (texts) => texts.length <= 20 && targetsIn(texts.join('\n')).length > 0,
			run: (at) => this.checkCard(at),
			// the right-click menu names everything found in the selected cards
			menu: (texts) => this.cardMenu(texts),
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

	// where and how the last result was saved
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

	cardMenu(texts) {
		const found = texts.length <= 20 ? targetsIn(texts.join('\n')) : [];
		const from = ({ path, ids }) => (ids.length === 1 ? { path, id: ids[0] } : null);
		const items = found.slice(0, 8).map((t) => ({ title: 'OSINT · ' + KINDS[t.type].label + ': ' + short(t.value), icon: KINDS[t.type].icon, run: (at) => this.check(t.value, from(at)) }));
		if (found.length > 1) {
			const some = found.slice(0, 6);
			items.push({ title: 'OSINT · проверить всё найденное (' + some.length + ')', icon: 'lucide-radar', run: (at) => this.checkAll(some, from(at)) });
			items.push({ title: 'OSINT · всё сразу на эту доску', icon: 'lucide-layout-dashboard', run: (at) => this.checkToBoard(some, at) });
		} else if (found.length === 1) items.push({ title: 'OSINT · результат сразу на эту доску', icon: 'lucide-layout-dashboard', run: (at) => this.checkToBoard(found, at) });
		return items;
	}

	async checkAll(found, origin) {
		const view = await this.open();
		for (const t of found) { view.origin = origin; view.lookup(t.value, null); }
	}

	// without opening anything: each address is looked up and its block is tied to the card it was found in
	async checkToBoard(found, { path, ids }) {
		let done = 0;
		for (const t of found) {
			const wait = new Notice('OSINT: проверяю ' + short(t.value) + ' (' + (done + 1) + ' из ' + found.length + ')…', 0);
			try {
				const { type, value: v } = detect(t.value), context = { keys: this.data.keys };
				const sections = await pool(chosenChecks(type, v, {}), 6, async (c) => {
					try { return { title: c.title, source: c.source, rows: await c.run(v, context), error: '' }; } catch (e) { return { title: c.title, source: c.source, rows: [], error: e.message || String(e) }; }
				});
				const picture = this.data.images === false ? '' : sections.map((s) => pictureOf(s.rows)).find(Boolean) || '';
				await deliver(this.app, { to: 'board', target: path, attachTo: ids.length === 1 ? ids[0] : null, open: true, folder: '', single: false }, { subject: v, kind: KINDS[type].label, sections, picture });
				done++;
			} catch (e) { new Notice('OSINT: ' + short(t.value) + ' — ' + e.message, 6000); }
			wait.hide();
		}
		if (done) new Notice('OSINT: добавлено на доску: ' + done, 4000);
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
module.exports.core = { detect, coinOf, isLocalIp, reverseName, rdapRows, under, subdomains, queries, exif, report, boardCards, checkSite, SITES, CHECKS, mailVerdict, protection, certRows, secretsIn, ownScripts, listing, phoneRows, keyRows, isDisposable, folderPath, fileName, fetchRaw, PATHS, safeLink, MoneyTrail, flowsOf, assetsOf, chainRows, trailLayout, trailCards, utxoLedger, tonLedger, safeImage, targetsIn, ownerOf, telegramPage, walletNames, chosenChecks, checkList, checksFor, tonFriendly, units, tally, utxoFlows, tonMoves, nftRows, giftPage, giftSlug, graphCards, addressKey, briefRows, flowRows, hourRows, safetyRows, compareRows, investigationCards, complaint, lookalikesOf, nameWalk, nameRows, nameCards, liveNames, packRows, unpackRows, Memory, isService, depositOf, withoutDust, sherlockToData, expandRoles, identifiersOf, organise, peopleCards, cleanRows, lookalikes, servicesIn, keyFor, KEYS, BY_HAND };
