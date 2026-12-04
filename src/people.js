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
