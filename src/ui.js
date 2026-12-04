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
