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
