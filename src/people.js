// ---------------------------------------------------------------- imported reports: clean, deduplicate, split into people, find what they share
const JUNK_VALUE = /^(?:[-–—_.,:;*#?!/\\|\s]*|n\/?a|null|none|undefined|nan|false|true|нет|нет данных|не найдено|не указан\w*|не определ\w+|неизвестно|неизвестный|отсутствует|пусто|empty|\[\]|\{\})$/i;
const norm = (s) => String(s).toLowerCase().replace(/ё/g, 'е').replace(/\s+/g, ' ').replace(/^[\s.,;:"'«»()-]+|[\s.,;:"'«»()-]+$/g, '');

const NAME_KEY = /^(фио|ф\.и\.о\.?|имя|фамилия|полное имя|имя и фамилия|владелец|абонент|name|full name)$/i;
const ID_KEYS = [
	['phone', /телефон|номер|phone|моб|tel/i],
	['email', /почт|e-?mail/i],
	['doc', /паспорт|инн|снилс|огрн|водител|права|документ/i],
	['address', /адрес|address|проживан|регистрац|прописк/i],
	['user', /ник|логин|username|id профиля|имя или id|аккаунт/i],
];
const KIND_LABEL = { phone: 'Телефон', email: 'Email', doc: 'Документ', address: 'Адрес', link: 'Профиль', user: 'Ник', birth: 'Дата рождения' };

const phoneKey = (s) => {
	let d = String(s).replace(/\D/g, '');
	if (d.length === 11 && d[0] === '8') d = '7' + d.slice(1);
	if (d.length === 10) d = '7' + d;
	return d.length >= 11 && d.length <= 15 ? d : '';
};
const nameTokens = (s) => norm(s).split(/[\s-]+/).filter((t) => t.length > 1 && /\p{L}/u.test(t));
const isFullName = (s) => nameTokens(s).length >= 2 && !/\d|@|https?:/.test(s) && String(s).length <= 80;

// the same value written twice, a placeholder, an empty cell: gone. Rows keep their order
function cleanRows(rows) {
	const seen = new Set(), out = [];
	for (const r of rows) {
		const value = String(r[1] || '').replace(/\s+/g, ' ').trim();
		if (!value || JUNK_VALUE.test(value) || JUNK_VALUE.test(String(r[0]).trim())) continue;
		const id = norm(r[0]) + '\u0000' + (phoneKey(value) || norm(value));
		if (seen.has(id)) continue;
		seen.add(id);
		out.push(row(String(r[0]).trim(), value, r[2], r[3]));
	}
	return out;
}

// what a record says about who it is
function identifiersOf(rows) {
	const names = [], birth = [], ids = [];
	const add = (kind, key, show) => { if (key && !ids.some((i) => i.kind === kind && i.key === key)) ids.push({ kind, key, show }); };
	for (const [k, v, url] of rows) {
		const key = String(k).trim();
		if (NAME_KEY.test(key)) { if (isFullName(v)) names.push(v); continue; }
		if (/рожд|birth/i.test(key)) { const d = /(\d{1,4})[.\-/](\d{1,2})[.\-/](\d{1,4})/.exec(v); if (d) birth.push(d.slice(1, 4).map((x) => x.padStart(2, '0')).sort().join('-')); continue; }
		if (/^https?:\/\//i.test(url || v)) { try { const u = new URL(url || v); add('link', u.hostname.replace(/^www\./, '') + u.pathname.replace(/\/+$/, '').toLowerCase(), url || v); } catch (e) { /* not an address */ } continue; }
		const em = /[^\s@<>()"',;]+@[^\s@]+\.[^\s@.]{2,}/.exec(v);
		if (em) { add('email', em[0].toLowerCase(), em[0].toLowerCase()); continue; }
		const kind = (ID_KEYS.find(([, re]) => re.test(key)) || [])[0];
		if (kind === 'phone') { const p = phoneKey(v); if (p) add('phone', p, '+' + p); }
		else if (kind === 'doc') { const d = String(v).replace(/\s/g, ''); if (d.length >= 6) add('doc', d, v); }
		else if (kind === 'address') { const a = norm(v); if (a.length >= 8) add('address', a, v); }
		else if (kind === 'user') add('user', norm(key + ' ' + v), v);
	}
	return { names, birth, ids };
}

const sameName = (a, b) => {
	const x = nameTokens(a), y = nameTokens(b), [small, big] = x.length <= y.length ? [x, y] : [y, x];
	return small.length >= 2 && small.every((t) => big.some((u) => u === t || (t.length > 3 && u.length > 3 && (u.startsWith(t.slice(0, -1)) || t.startsWith(u.slice(0, -1))))));
};

// records → people. A person is a name; a phone or an address that two names share is an intersection, not a reason to merge them
function splitPeople(records) {
	const recs = records.map((rec, i) => Object.assign({ i }, rec, identifiersOf(rec.rows)));
	const named = recs.filter((r) => r.names.length), people = [];
	for (const r of named) {
		const home = people.find((p) => p.names.some((n) => r.names.some((m) => sameName(n, m))) && !(p.birth.size && r.birth.length && !r.birth.some((b) => p.birth.has(b))));
		const p = home || people[people.push({ names: [], birth: new Set(), recs: [] }) - 1];
		p.recs.push(r); p.names.push(...r.names); for (const b of r.birth) p.birth.add(b);
	}
	const loose = [], links = [];
	for (const r of recs.filter((x) => !x.names.length)) {
		const owners = people.filter((p) => p.recs.some((q) => q.ids.some((a) => r.ids.some((b) => a.kind !== 'address' && a.key === b.key))));
		if (owners.length === 1) owners[0].recs.push(r);
		else { loose.push(r); for (const p of owners) links.push({ p, r }); }
	}
	return { people, loose, links };
}

function personName(p) {
	const count = new Map();
	for (const n of p.names) count.set(n.trim(), (count.get(n.trim()) || 0) + 1);
	return [...count.entries()].sort((a, b) => b[1] - a[1] || b[0].length - a[0].length)[0][0];
}

function mergedRows(recs) {
	const sources = [...new Set(recs.map((r) => r.title))];
	const rows = cleanRows(recs.flatMap((r) => r.rows)).filter((r) => !NAME_KEY.test(r[0]));
	return { rows, sources };
}

// the whole import: sections in, { sections, people, shared } out
function organise(data) {
	const records = data.sections.map((s) => ({ title: s.title, rows: cleanRows(s.rows) })).filter((r) => r.rows.length);
	const { people, loose, links } = splitPeople(records);
	const out = Object.assign({}, data, { sections: [], people: [], shared: [] });
	if (!people.length) { out.sections = records.map((r) => ({ title: r.title, rows: r.rows })); return out; }

	// who holds which identifier
	const holders = new Map();
	people.forEach((p, i) => {
		for (const r of p.recs) for (const id of r.ids) { const k = id.kind + '\u0000' + id.key; if (!holders.has(k)) holders.set(k, { kind: id.kind, show: id.show, who: new Set(), at: new Set() }); holders.get(k).who.add(i); holders.get(k).at.add(r.title); }
	});
	for (const { p, r } of links) for (const id of r.ids) { const h = holders.get(id.kind + '\u0000' + id.key); if (h) h.who.add(people.indexOf(p)); }
	const shared = [...holders.values()].filter((h) => h.who.size > 1);

	out.people = people.map((p, i) => {
		const m = mergedRows(p.recs), mine = [...holders.values()].filter((h) => h.who.has(i) && h.who.size === 1);
		return { name: personName(p), rows: m.rows, sources: m.sources, ids: mine.map((h) => ({ kind: h.kind, show: h.show })) };
	});
	out.shared = shared.map((h) => ({ kind: h.kind, show: h.show, who: [...h.who] }));

	if (people.length > 1) {
		out.sections.push({ title: 'Личности', source: 'отчёт', rows: out.people.map((p) => row(p.name, p.rows.length + ' полей · источников: ' + p.sources.length)) });
		if (shared.length) out.sections.push({ title: 'Пересечения', source: 'отчёт', rows: shared.map((h) => row(KIND_LABEL[h.kind] || h.kind, h.show + ' — у: ' + [...h.who].map((i) => out.people[i].name).join(', '), undefined, 'warn')) });
	}
	for (const p of out.people) out.sections.push({ title: people.length > 1 || p.name ? p.name : 'Личность', source: 'источников: ' + p.sources.length, rows: p.rows.concat(p.sources.length ? [row('Источники', p.sources.join(', '))] : []) });
	if (loose.length) { const m = mergedRows(loose); out.sections.push({ title: 'Без имени', source: 'источников: ' + m.sources.length, rows: m.rows }); }
	return out;
}

// a real graph: the subject on top, a card per person, what each holds alone below them, what several share in the bottom row
function peopleCards(data, when) {
	const W = 340, GAP = 70, people = data.people, cards = [];
	const cap = people.slice(0, 12), n = cap.length, span = n * W + (n - 1) * GAP;
	const text = (p) => '## ' + code(p.name).slice(1, -1) + '\n\n' + p.rows.slice(0, 10).map((r) => '- ' + r[0] + ': ' + code(r[1])).join('\n') + (p.rows.length > 10 ? '\n\nЕщё полей: ' + (p.rows.length - 10) : '') + '\n\nИсточников: ' + p.sources.length;
	cards.push({ text: '## ' + code(data.subject) + '\n\n' + data.kind + ' · ' + when + '\n\nЛичностей: ' + people.length, w: 300, x: Math.round(span / 2 - 150), y: 0, color: '#c98b59', links: [] });
	let low = 0;
	const personAt = [];
	cap.forEach((p, i) => {
		const x = i * (W + GAP), at = cards.length;
		personAt[i] = at;
		cards.push({ text: text(p), w: W, x, y: 230, links: [{ from: 0 }] });
		const mine = p.ids.slice(0, 6);
		mine.forEach((id, k) => cards.push({ text: '**' + (KIND_LABEL[id.kind] || id.kind) + '**\n\n' + code(id.show), w: W - 80, x: x + 40, y: 230 + 70 + Math.min(10, p.rows.length) * 26 + 150 + k * 100, links: [{ from: at }] }));
		low = Math.max(low, 230 + 70 + Math.min(10, p.rows.length) * 26 + 150 + mine.length * 100);
	});
	data.shared.filter((h) => h.who.every((i) => i < n)).slice(0, 30).forEach((h, k) => {
		const at = h.who.map((i) => personAt[i]);
		const mid = h.who.reduce((s, i) => s + i * (W + GAP) + W / 2, 0) / h.who.length;
		cards.push({ text: '**Общее: ' + (KIND_LABEL[h.kind] || h.kind) + '**\n\n' + code(h.show), w: 280, x: Math.round(mid - 140), y: low + 60 + (k % 3) * 110, color: '#d6b43c', links: at.map((from) => ({ from })) });
	});
	return cards.slice(0, 200);
}
