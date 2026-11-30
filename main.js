'use strict';
// OSINT for Basalt: lookups in public registries and public APIs, search queries, photo metadata, a report as a note.
// A request goes out only when a button is pressed, and only to the sources named next to the result.
const { Plugin, ItemView, Notice, requestUrl } = require('obsidian');

const VIEW = 'basalt-osint';

// ---------------------------------------------------------------- what was typed
function detect(raw) {
	let s = String(raw || '').trim();
	if (!s) return { type: 'empty', value: '' };
	if (/^https?:\/\//i.test(s)) { try { s = new URL(s).hostname; } catch (e) { return { type: 'text', value: s }; } }
	if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return s.split('.').every((n) => +n <= 255) ? { type: 'ip', value: s } : { type: 'text', value: s };
	if (/^[0-9a-f:]+$/i.test(s) && (s.match(/:/g) || []).length >= 2) return { type: 'ip', value: s.toLowerCase() };
	if (/^@[\w.-]{2,39}$/.test(s)) return { type: 'user', value: s.slice(1) };
	if (/^([a-z0-9¡-￿]([a-z0-9¡-￿-]{0,61}[a-z0-9¡-￿])?\.)+([a-z¡-￿]{2,63}|xn--[a-z0-9-]+)\.?$/i.test(s)) {
		try { return { type: 'domain', value: new URL('http://' + s.replace(/\.$/, '')).hostname }; } catch (e) { return { type: 'text', value: s }; }
	}
	if (/^[\w.-]{2,39}$/.test(s)) return { type: 'user', value: s };
	return { type: 'text', value: s };
}

// addresses of home and office networks say nothing in public registries and are not sent anywhere
function isLocalIp(ip) {
	if (ip.includes(':')) return /^(::1?$|f[cd]|fe[89ab])/i.test(ip);
	const [a, b] = ip.split('.').map(Number);
	return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224;
}

function reverseName(ip) {
	if (!ip.includes(':')) return ip.split('.').reverse().join('.') + '.in-addr.arpa';
	const [head, tail] = ip.split('::'), h = head ? head.split(':') : [], t = tail ? tail.split(':') : [];
	const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
	return groups.map((g) => g.padStart(4, '0')).join('').split('').reverse().join('.') + '.ip6.arpa';
}

// ---------------------------------------------------------------- network
async function get(url) {
	let timer;
	const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('нет ответа за 25 секунд')), 25000); });
	try {
		const r = await Promise.race([requestUrl({ url, throw: false, headers: { Accept: 'application/json' } }), late]);
		let json = null; try { json = JSON.parse(r.text); } catch (e) { /* not JSON */ }
		return { status: r.status, json };
	} finally { clearTimeout(timer); }
}
function expect(r) {
	if (r.status !== 200 || r.json === null) throw new Error(r.status === 429 ? 'слишком много запросов, повторите позже' : 'ответ ' + r.status);
	return r.json;
}

// ---------------------------------------------------------------- domains and addresses
const DNS_CODE = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };
async function dns(name, type) {
	const j = expect(await get('https://dns.google/resolve?name=' + encodeURIComponent(name) + '&type=' + type));
	if (j.Status !== 0 && j.Status !== 3) throw new Error('DNS-ошибка ' + j.Status);
	return (j.Answer || []).filter((a) => a.type === DNS_CODE[type]).map((a) => String(a.data));
}
async function dnsRows(domain) {
	const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT'];
	const got = await Promise.all(types.map((t) => dns(domain, t)));
	return types.flatMap((t, i) => got[i].map((v) => [t, v]));
}

const vcardName = (e) => { const f = e && e.vcardArray && e.vcardArray[1] && e.vcardArray[1].find((x) => x[0] === 'fn'); return f ? String(f[3]) : ''; };
function rdapRows(j) {
	const rows = [];
	const add = (k, v) => { if (v) rows.push([k, String(v)]); };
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
	const r = await get('https://rdap.org/' + kind + '/' + encodeURIComponent(value));
	if (r.status === 404) throw new Error('в реестре RDAP записи нет (не все зоны его поддерживают)');
	return rdapRows(expect(r));
}

function subdomains(list, domain) {
	const out = new Set();
	for (const c of list) for (const n of String(c.name_value || '').split('\n')) {
		const h = n.trim().toLowerCase().replace(/^\*\./, '');
		if (h !== domain && h.endsWith('.' + domain) && /^[\w.-]+$/.test(h)) out.add(h);
	}
	return [...out].sort();
}

// ---------------------------------------------------------------- user names: public APIs that say plainly "yes" or "no"
const enc = encodeURIComponent;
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
];
async function checkSite(site, user) {
	try {
		const r = await get(site.api(user)), has = site.has(r);
		return { site: site.n, state: has === true ? 'yes' : has === false ? 'no' : 'unknown', note: has === null ? 'ответ ' + r.status : '', url: site.page(user) };
	} catch (e) { return { site: site.n, state: 'unknown', note: e.message, url: site.page(user) }; }
}
const STATE = { yes: 'есть', no: 'нет', unknown: 'неизвестно' };

// ---------------------------------------------------------------- search queries (nothing is sent until one is opened)
function queries(value, type) {
	const q = '"' + value.replace(/"/g, '') + '"';
	if (type === 'domain') return [
		['Страницы сайта', 'site:' + value],
		['Документы', 'site:' + value + ' (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)'],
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
	const add = (k, val) => { if (val) rows.push([k, String(val)]); };
	add('Камера', [main.get(0x010f), main.get(0x0110)].filter(Boolean).join(' '));
	add('Программа', main.get(0x0131));
	add('Снято', sub.get(0x9003) || main.get(0x0132));
	add('Автор', main.get(0x013b));
	const deg = (a, ref) => (Array.isArray(a) && a.length === 3 ? (a[0] + a[1] / 60 + a[2] / 3600) * (/[SW]/.test(ref || '') ? -1 : 1) : null);
	const lat = deg(gps.get(2), gps.get(1)), lon = deg(gps.get(4), gps.get(3));
	if (lat !== null && lon !== null && (lat || lon)) add('Координаты', lat.toFixed(6) + ', ' + lon.toFixed(6));
	return rows;
}

// ---------------------------------------------------------------- report
// everything that came from outside goes into code spans: a record must not turn into a link, an image or markup in the note
const code = (s) => '`' + String(s).replace(/[`\r\n|]+/g, ' ').slice(0, 600) + '`';
function report(subject, sections, when) {
	const out = ['# OSINT: ' + code(subject), '', 'Собрано ' + when + '.'];
	for (const s of sections) {
		out.push('', '## ' + s.title, '', 'Источник: ' + s.source, '');
		if (s.error) out.push('Не получено: ' + code(s.error));
		else if (!s.rows.length) out.push('Ничего не найдено.');
		else for (const r of s.rows) out.push('- ' + r[0] + ': ' + code(r[1]) + (r[2] ? ' — <' + r[2] + '>' : ''));
	}
	return out.join('\n') + '\n';
}

// ---------------------------------------------------------------- the tab
class OsintView extends ItemView {
	getViewType() { return VIEW; }
	getDisplayText() { return 'OSINT'; }
	getIcon() { return 'lucide-radar'; }

	async onOpen() {
		this.run = 0; this.subject = ''; this.sections = new Map();
		const el = this.contentEl; el.empty(); el.addClass('bos');
		const bar = el.createDiv({ cls: 'bos-bar' });
		this.input = bar.createEl('input', { type: 'text', attr: { placeholder: 'Домен, IP, @ник или любой текст', spellcheck: 'false', 'aria-label': 'Что искать' } });
		this.go = bar.createEl('button', { text: 'Найти', cls: 'mod-cta' });
		const photo = bar.createEl('button', { text: 'Метаданные фото…' });
		this.save = bar.createEl('button', { text: 'В заметку' });
		this.save.disabled = true;
		const picker = bar.createEl('input', { type: 'file', attr: { accept: 'image/jpeg' } });
		picker.hide();
		this.out = el.createDiv({ cls: 'bos-out' });
		this.go.addEventListener('click', () => this.search());
		this.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') this.search(); });
		photo.addEventListener('click', () => picker.click());
		picker.addEventListener('change', () => { const f = picker.files[0]; picker.value = ''; if (f) this.photo(f); });
		this.save.addEventListener('click', () => this.toNote().catch((e) => new Notice('Заметка не сохранена: ' + e.message)));
	}

	async onClose() { this.run++; }

	start(subject) {
		this.run++; this.subject = subject; this.sections = new Map(); this.save.disabled = true; this.out.empty();
		return this.run;
	}

	// one block of results; `job` returns rows [name, value, link?]
	async section(run, title, source, job) {
		const box = this.out.createDiv({ cls: 'bos-sec' }), head = box.createDiv({ cls: 'bos-head' });
		head.createSpan({ text: title, cls: 'bos-title' }); head.createSpan({ text: source, cls: 'bos-src' });
		const body = box.createDiv({ cls: 'bos-body', text: 'Запрашиваю…' });
		const data = { title, source, rows: [], error: '' };
		this.sections.set(title, data);
		try { data.rows = await job(); } catch (e) { data.error = e.message; }
		if (run !== this.run) return;
		body.empty();
		if (data.error) body.createDiv({ text: 'Не получено: ' + data.error, cls: 'bos-err' });
		else if (!data.rows.length) body.createDiv({ text: 'Ничего не найдено.', cls: 'bos-none' });
		for (const [name, value, link] of data.rows) {
			const row = body.createDiv({ cls: 'bos-row' });
			row.createSpan({ text: name, cls: 'bos-k' }); row.createSpan({ text: value, cls: 'bos-v' + (value === STATE.yes ? ' is-yes' : '') });
			if (link) this.link(row, 'открыть', link);
		}
		this.save.disabled = false;
	}

	link(parent, text, url) {
		const a = parent.createEl('a', { text, href: url, cls: 'bos-link' });
		a.addEventListener('click', (e) => { e.preventDefault(); window.open(url, '_blank'); });
	}

	queryBlock(value, type) {
		const box = this.out.createDiv({ cls: 'bos-sec' }), head = box.createDiv({ cls: 'bos-head' });
		head.createSpan({ text: 'Поисковые запросы', cls: 'bos-title' }); head.createSpan({ text: 'открываются в браузере по нажатию', cls: 'bos-src' });
		const body = box.createDiv({ cls: 'bos-body' });
		for (const [name, q] of queries(value, type)) {
			const row = body.createDiv({ cls: 'bos-row' });
			row.createSpan({ text: name, cls: 'bos-k' }); row.createSpan({ text: q, cls: 'bos-v' });
			for (const [label, base] of ENGINES) this.link(row, label, base + enc(q));
		}
	}

	search() {
		const { type, value } = detect(this.input.value);
		if (type === 'empty') return;
		const run = this.start(value);
		if (type === 'domain') {
			this.section(run, 'DNS', 'dns.google', () => dnsRows(value));
			this.section(run, 'Регистрация', 'rdap.org', () => rdap('domain', value));
			this.section(run, 'Поддомены из сертификатов', 'crt.sh', async () => {
				const all = subdomains(expect(await get('https://crt.sh/?q=' + enc('%.' + value) + '&output=json')), value);
				const rows = all.slice(0, 200).map((h) => ['Имя', h]);
				if (all.length > 200) rows.push(['Ещё', String(all.length - 200)]);
				return rows;
			});
			this.section(run, 'Веб-архив', 'archive.org', async () => {
				const j = expect(await get('https://archive.org/wayback/available?url=' + enc(value)));
				const s = j.archived_snapshots && j.archived_snapshots.closest;
				return s ? [['Последняя копия', String(s.timestamp).replace(/^(\d{4})(\d\d)(\d\d).*/, '$1-$2-$3'), String(s.url).replace(/^http:/, 'https:').replace(/[<>\s]/g, '')]] : [];
			});
		} else if (type === 'ip') {
			if (isLocalIp(value)) { this.out.createDiv({ text: 'Это адрес локальной сети: в открытых реестрах о нём ничего нет.', cls: 'bos-none' }); return; }
			this.section(run, 'Обратная DNS-запись', 'dns.google', async () => (await dns(reverseName(value), 'PTR')).map((v) => ['PTR', v]));
			this.section(run, 'Сеть', 'rdap.org', () => rdap('ip', value));
		} else if (type === 'user') {
			this.section(run, 'Учётные записи с этим ником', 'открытые API самих сайтов', async () => (await Promise.all(SITES.map((s) => checkSite(s, value)))).map((r) => [r.site, STATE[r.state] + (r.note ? ' (' + r.note + ')' : ''), r.state === 'no' ? undefined : r.url]));
			this.out.createDiv({ text: 'Одинаковый ник ещё не значит, что это один и тот же человек.', cls: 'bos-none' });
		}
		this.queryBlock(value, type);
	}

	async photo(file) {
		const run = this.start(file.name);
		await this.section(run, 'Метаданные фото', 'файл на этом компьютере, никуда не отправляется', async () => exif(await file.arrayBuffer()));
	}

	async toNote() {
		const sections = [...this.sections.values()];
		if (!sections.length) return;
		const vault = this.app.vault, dir = 'OSINT';
		if (!(await vault.adapter.exists(dir))) await vault.createFolder(dir);
		const now = new Date(), when = now.toLocaleString('ru-RU');
		const base = dir + '/' + (this.subject.replace(/[\\/:*?"<>|#^[\]]+/g, '_').slice(0, 60) || 'отчёт') + ' ' + now.toISOString().slice(0, 10);
		let path = base + '.md';
		for (let n = 2; await vault.adapter.exists(path); n++) path = base + ' ' + n + '.md';
		const file = await vault.create(path, report(this.subject, sections, when));
		await this.app.workspace.getLeaf('tab').openFile(file);
	}
}

class OsintPlugin extends Plugin {
	async onload() {
		this.registerView(VIEW, (leaf) => new OsintView(leaf));
		this.addRibbonIcon('lucide-radar', 'OSINT', () => this.open());
		this.addCommand({ id: 'open', name: 'Открыть', callback: () => this.open() });
	}

	async open() {
		let leaf = this.app.workspace.getLeavesOfType(VIEW)[0];
		if (!leaf) { leaf = this.app.workspace.getLeaf('tab'); await leaf.setViewState({ type: VIEW, active: true }); }
		this.app.workspace.revealLeaf(leaf);
	}
}

module.exports = OsintPlugin;
module.exports.core = { detect, isLocalIp, reverseName, rdapRows, subdomains, queries, exif, report, checkSite, SITES };
