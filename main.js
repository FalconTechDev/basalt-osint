'use strict';
// OSINT for Basalt: lookups in public registries and public APIs, search queries, photo metadata, a report as a note.
// A request goes out only when a button is pressed, and only to the sources named next to the result.
const { Plugin, ItemView, Notice, requestUrl, setIcon } = require('obsidian');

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
const KINDS = {
	domain: { label: 'Домен', icon: 'lucide-globe', example: 'example.com', what: 'DNS, регистрация, поддомены, веб-архив' },
	ip: { label: 'IP-адрес', icon: 'lucide-network', example: '1.1.1.1', what: 'Обратная запись и сеть' },
	user: { label: 'Ник', icon: 'lucide-at-sign', example: '@octocat', what: 'Учётные записи на ' + SITES.length + ' сайтах' },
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
	a.addEventListener('click', (e) => { e.preventDefault(); window.open(url, '_blank'); });
	return a;
}

// how each kind of result is drawn; the rows themselves are the same ones the note is made of
function drawRows(body, rows) {
	const table = body.createDiv({ cls: 'bos-table' });
	let last = null;
	for (const [name, text, url] of rows) {
		const row = table.createDiv({ cls: 'bos-row' + (name === last ? ' is-more' : '') });
		row.createDiv({ text: name === last ? '' : name, cls: 'bos-k' });
		const cell = row.createDiv({ cls: 'bos-cell' });
		value(cell, text);
		if (url) link(cell, 'открыть', url);
		last = name;
	}
}
function drawAccounts(body, rows) {
	const there = rows.filter((r) => r[1] === STATE.yes), no = rows.filter((r) => r[1] === STATE.no), unsure = rows.filter((r) => r[1] !== STATE.yes && r[1] !== STATE.no);
	const grid = body.createDiv({ cls: 'bos-grid' });
	for (const [name, state, url] of there.concat(unsure)) {
		const card = link(grid, '', url, 'bos-acc ' + (state === STATE.yes ? 'is-yes' : 'is-unknown'));
		card.createSpan({ cls: 'bos-dot' });
		const t = card.createDiv({ cls: 'bos-acc-text' });
		t.createDiv({ text: name, cls: 'bos-acc-name' }); t.createDiv({ text: state === STATE.yes ? url.replace(/^https:\/\//, '') : state, cls: 'bos-acc-sub' });
		icon(card, 'lucide-arrow-up-right', 'bos-acc-go');
	}
	if (no.length) {
		const line = body.createDiv({ cls: 'bos-absent' });
		line.createSpan({ text: 'Нет на:', cls: 'bos-muted' });
		for (const r of no) line.createSpan({ text: r[0], cls: 'bos-chip' });
	}
	body.createDiv({ text: 'Одинаковый ник ещё не значит, что это один и тот же человек.', cls: 'bos-muted bos-foot' });
}
function drawNames(body, rows) {
	let filter = null;
	if (rows.length > 12) filter = body.createEl('input', { type: 'text', cls: 'bos-filter', attr: { placeholder: 'Фильтр', spellcheck: 'false', 'aria-label': 'Фильтр по именам' } });
	const list = body.createDiv({ cls: 'bos-names' });
	const cells = rows.map(([name, text]) => (name === 'Имя' ? value(list, text) : list.createSpan({ text: name.toLowerCase() + ' ' + text, cls: 'bos-muted' })));
	if (filter) filter.addEventListener('input', () => { const q = filter.value.trim().toLowerCase(); cells.forEach((c, i) => { c.style.display = !q || rows[i][1].includes(q) ? '' : 'none'; }); });
}

class OsintView extends ItemView {
	getViewType() { return VIEW; }
	getDisplayText() { return 'OSINT'; }
	getIcon() { return 'lucide-radar'; }

	async onOpen() {
		this.run = 0; this.subject = ''; this.sections = new Map(); this.recent = [];
		const el = this.contentEl; el.empty(); el.addClass('bos');
		this.scroll = el.createDiv({ cls: 'bos-scroll' });
		const page = this.scroll.createDiv({ cls: 'bos-page' });
		const top = page.createDiv({ cls: 'bos-top' });
		const box = top.createDiv({ cls: 'bos-search' });
		icon(box, 'lucide-search', 'bos-lens');
		this.input = box.createEl('input', { type: 'text', attr: { placeholder: 'Домен, IP, @ник или любой текст', spellcheck: 'false', 'aria-label': 'Что искать' } });
		this.kind = box.createSpan({ cls: 'bos-kind' });
		this.go = button(box, '', 'Найти', 'mod-cta');
		this.picker = top.createEl('input', { type: 'file', attr: { accept: 'image/jpeg' } });
		this.picker.hide();
		tool(top, 'lucide-image', 'Метаданные фото', () => this.picker.click());
		this.out = page.createDiv({ cls: 'bos-out' });
		this.input.addEventListener('input', () => this.showKind());
		this.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') this.search(); });
		this.go.addEventListener('click', () => this.search());
		this.picker.addEventListener('change', () => { const f = this.picker.files[0]; this.picker.value = ''; if (f) this.photo(f); });
		el.addEventListener('dragover', (e) => { e.preventDefault(); e.stopPropagation(); });
		el.addEventListener('drop', (e) => { e.preventDefault(); e.stopPropagation(); const f = e.dataTransfer && e.dataTransfer.files[0]; if (f) this.photo(f); });
		this.home();
	}

	async onClose() { this.run++; }

	showKind() {
		const { type } = detect(this.input.value);
		this.kind.setText(type === 'empty' ? '' : KINDS[type].label);
	}

	// the first screen: what can be typed here, and what was looked up since the tab was opened (kept nowhere)
	home() {
		this.run++; this.out.empty();
		const tiles = this.out.createDiv({ cls: 'bos-tiles' });
		for (const [key, k] of Object.entries(KINDS)) {
			const t = tiles.createEl('button', { cls: 'bos-tile' });
			icon(t, k.icon);
			t.createDiv({ text: k.label, cls: 'bos-tile-name' });
			t.createDiv({ text: k.what, cls: 'bos-muted' });
			t.createDiv({ text: k.example, cls: 'bos-example' });
			t.addEventListener('click', () => {
				if (key === 'photo') { this.picker.click(); return; }
				this.input.setAttribute('placeholder', 'Например: ' + k.example);
				this.input.focus();
			});
		}
		if (this.recent.length) {
			const line = this.out.createDiv({ cls: 'bos-absent' });
			line.createSpan({ text: 'Недавние:', cls: 'bos-muted' });
			for (const v of this.recent) line.createEl('button', { text: v, cls: 'bos-chip is-link' }).addEventListener('click', () => { this.input.value = v; this.search(); });
		}
	}

	start(subject, type) {
		this.run++; this.subject = subject; this.sections = new Map(); this.total = 0; this.done = 0;
		this.out.empty(); this.scroll.scrollTop = 0;
		const head = this.out.createDiv({ cls: 'bos-subject' });
		tool(head, 'lucide-arrow-left', 'К началу', () => { this.input.value = ''; this.showKind(); this.home(); });
		icon(head, KINDS[type].icon, 'bos-subject-icon');
		const t = head.createDiv({ cls: 'bos-subject-text' });
		value(t, subject, 'bos-name');
		this.state = t.createDiv({ cls: 'bos-muted' });
		this.save = button(head, 'lucide-file-plus-2', 'В заметку');
		this.save.disabled = true;
		this.save.addEventListener('click', () => this.toNote().catch((e) => new Notice('Заметка не сохранена: ' + e.message)));
		this.tabs = this.out.createDiv({ cls: 'bos-jump' });
		this.cards = this.out.createDiv({ cls: 'bos-cards' });
		this.progress(type);
		return this.run;
	}

	progress(type) {
		if (type) this.type = type;
		const failed = [...this.sections.values()].filter((d) => d.error).length;
		this.state.setText(KINDS[this.type].label + (!this.total ? '' : this.done < this.total ? ' · получено ' + this.done + ' из ' + this.total : failed ? ' · готово, не ответили: ' + failed : ' · готово'));
	}

	card(title, source) {
		const el = this.cards.createDiv({ cls: 'bos-card' }), head = el.createDiv({ cls: 'bos-head' });
		head.createSpan({ text: title, cls: 'bos-title' });
		const count = head.createSpan({ cls: 'bos-count' });
		head.createSpan({ text: source, cls: 'bos-src' });
		const tools = head.createDiv({ cls: 'bos-tools' });
		const body = el.createDiv({ cls: 'bos-body' });
		const jump = this.tabs.createEl('button', { cls: 'bos-chip is-link' });
		jump.createSpan({ cls: 'bos-dot' }); jump.createSpan({ text: title });
		jump.addEventListener('click', () => el.scrollIntoView({ behavior: 'smooth', block: 'start' }));
		return { el, count, tools, body, jump };
	}

	// one block of results; `job` returns rows [name, value, link?]
	async section(run, title, source, job, draw) {
		const card = this.card(title, source), data = { title, source, rows: [], error: '' };
		this.sections.set(title, data);
		this.total++;
		const load = async () => {
			card.body.empty(); card.tools.empty(); card.count.setText('');
			card.jump.className = 'bos-chip is-link is-wait';
			const wait = card.body.createDiv({ cls: 'bos-wait' });
			for (let i = 0; i < 3; i++) wait.createDiv();
			data.error = ''; data.rows = [];
			try { data.rows = await job(); } catch (e) { data.error = e.message; }
			if (run !== this.run) return false;
			card.body.empty();
			card.jump.className = 'bos-chip is-link ' + (data.error ? 'is-bad' : data.rows.length ? 'is-good' : 'is-none');
			if (data.error) {
				const line = card.body.createDiv({ cls: 'bos-fail' });
				line.createSpan({ text: 'Не получено: ' + data.error, cls: 'bos-err' });
				button(line, 'lucide-rotate-cw', 'Повторить').addEventListener('click', async () => { this.done--; this.progress(); if (await load()) { this.done++; this.progress(); } });
			} else if (!data.rows.length) card.body.createDiv({ text: 'Ничего не найдено.', cls: 'bos-muted' });
			else {
				const found = draw === drawAccounts ? data.rows.filter((r) => r[1] === STATE.yes).length : data.rows.length;
				card.count.setText(String(found));
				tool(card.tools, 'lucide-copy', 'Скопировать всё', () => copy(data.rows.map((r) => r[0] + ': ' + r[1] + (r[2] && r[1] !== STATE.no ? ' ' + r[2] : '')).join('\n'), title));
				(draw || drawRows)(card.body, data.rows);
			}
			return true;
		};
		if (await load()) { this.done++; this.save.disabled = false; this.progress(); }
	}

	queryCard(text, type) {
		const card = this.card('Поисковые запросы', 'открываются в браузере');
		card.jump.className = 'bos-chip is-link is-none';
		for (const [name, q] of queries(text, type)) {
			const row = card.body.createDiv({ cls: 'bos-query' });
			const left = row.createDiv({ cls: 'bos-query-text' });
			left.createDiv({ text: name }); value(left, q, 'bos-q');
			const right = row.createDiv({ cls: 'bos-engines' });
			for (const [label, base] of ENGINES) link(right, label, base + enc(q), 'bos-chip is-link');
		}
	}

	search() {
		const found = detect(this.input.value), type = found.type, v = found.value;
		if (type === 'empty') return;
		this.recent = [this.input.value.trim(), ...this.recent.filter((x) => x !== this.input.value.trim())].slice(0, 8);
		this.showKind();
		const run = this.start(v, type);
		if (type === 'domain') {
			this.section(run, 'DNS', 'dns.google', () => dnsRows(v));
			this.section(run, 'Регистрация', 'rdap.org', () => rdap('domain', v));
			this.section(run, 'Поддомены', 'сертификаты, crt.sh', async () => {
				const all = subdomains(expect(await get('https://crt.sh/?q=' + enc('%.' + v) + '&output=json')), v);
				const rows = all.slice(0, 200).map((h) => ['Имя', h]);
				if (all.length > 200) rows.push(['Ещё', String(all.length - 200)]);
				return rows;
			}, drawNames);
			this.section(run, 'Веб-архив', 'archive.org', async () => {
				const j = expect(await get('https://archive.org/wayback/available?url=' + enc(v)));
				const s = j.archived_snapshots && j.archived_snapshots.closest;
				return s ? [['Последняя копия', String(s.timestamp).replace(/^(\d{4})(\d\d)(\d\d).*/, '$1-$2-$3'), String(s.url).replace(/^http:/, 'https:').replace(/[<>\s]/g, '')]] : [];
			});
		} else if (type === 'ip') {
			if (isLocalIp(v)) { this.cards.createDiv({ text: 'Это адрес локальной сети: в открытых реестрах о нём ничего нет, никуда он не отправлен.', cls: 'bos-card bos-muted' }); return; }
			this.section(run, 'Обратная запись', 'dns.google', async () => (await dns(reverseName(v), 'PTR')).map((x) => ['PTR', x]));
			this.section(run, 'Сеть', 'rdap.org', () => rdap('ip', v));
		} else if (type === 'user') {
			this.section(run, 'Учётные записи', 'открытые API сайтов', async () => (await Promise.all(SITES.map((s) => checkSite(s, v)))).map((r) => [r.site, STATE[r.state] + (r.note ? ' (' + r.note + ')' : ''), r.state === 'no' ? undefined : r.url]), drawAccounts);
		}
		this.queryCard(v, type);
	}

	async photo(file) {
		const run = this.start(file.name, 'photo');
		await this.section(run, 'Метаданные', 'файл читается на этом компьютере', async () => exif(await file.arrayBuffer()));
	}

	async toNote() {
		const sections = [...this.sections.values()];
		if (!sections.length) return;
		const vault = this.app.vault, dir = 'OSINT';
		if (!(await vault.adapter.exists(dir))) await vault.createFolder(dir);
		const now = new Date(), when = now.toLocaleString('ru-RU');
		const base = dir + '/' + (this.subject.replace(/[\\/:*?"<>|#^[\]]+/g, '_').slice(0, 60) || 'отчёт') + ' ' + [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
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
