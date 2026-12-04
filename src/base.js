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
