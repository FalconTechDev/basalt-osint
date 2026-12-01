// ---------------------------------------------------------------- the tab: an investigation
// On the left the case: everything looked up, each thing under the one it was found from. In the middle one subject at
// a time: a summary first, then tabs by theme. A subject is fetched once; coming back to it is instant.
const TABS = {
	domain: [['net', 'Сеть', ['dns', 'host', 'neighbours']], ['mail', 'Почта и DNS', ['mail', 'dnssec', 'services']], ['names', 'Имена', ['subs', 'lookalike']], ['history', 'Репутация и история', ['rdap', 'standing', 'threat', 'urlscan', 'wayback']], ['site', 'Сайт', []], ['audit', 'Аудит', []]],
	ip: [['place', 'Где и чьё', ['geo', 'ptr', 'net', 'routing']], ['surface', 'Порты и соседи', ['ports', 'epss', 'neighbours']], ['rep', 'Репутация', ['bl', 'tor']]],
	email: [['main', 'Почта и утечки', ['maildomain', 'breaches']], ['who', 'Профили', ['gravatar', 'ghmail']]],
	user: [['acc', 'Аккаунты', ['accounts', 'byhand']], ['prof', 'Профили', ['ghuser', 'keybase', 'sshkeys']]],
	crypto: [['wallet', 'Кошелёк', ['wallet', 'account']], ['trace', 'Цепочка денег', []], ['peers', 'С кем переводы', ['peers']], ['ops', 'Операции', ['history']], ['assets', 'Подарки и токены', ['nfts', 'tokens', 'btc']]],
	tx: [['main', 'Операция', ['tx']]],
	gift: [['gift', 'Подарок', ['gift', 'giftlinks']], ['owner', 'Владелец', ['giftowner']]],
	phone: [['main', 'Номер', ['phone', 'phonelinks']]],
	text: [],
	photo: [['main', 'Метаданные', []]],
};
// what the summary shows from each kind of subject: [check, how many rows]
const KEY_FACTS = { domain: [['rdap', 4], ['dns', 3], ['standing', 1]], ip: [['geo', 4], ['ptr', 1], ['ports', 2]], email: [['maildomain', 2], ['breaches', 1]], user: [['ghuser', 4]], crypto: [['account', 5], ['wallet', 1]], tx: [['tx', 6]], gift: [['gift', 6]], phone: [['phone', 5]], text: [], photo: [] };
const START_GROUPS = [['Блокчейн и Telegram', ['crypto', 'gift', 'tx']], ['Люди и контакты', ['user', 'email', 'phone']], ['Сайты и сети', ['domain', 'ip']], ['Прочее', ['text', 'photo']]];
const trimmed = (s, n) => (s.length > n ? s.slice(0, Math.ceil(n / 2)) + '…' + s.slice(-Math.floor(n / 2) + 1) : s);

class OsintView extends ItemView {
	constructor(leaf, plugin) { super(leaf); this.plugin = plugin; }
	getViewType() { return VIEW; }
	getDisplayText() { return 'OSINT'; }
	getIcon() { return 'lucide-radar'; }

	async onOpen() {
		this.entities = new Map(); this.current = null; this.allowed = new Set(); this.history_ = []; this.origin = null;
		const el = this.contentEl; el.empty(); el.addClass('bos');
		const app = el.createDiv({ cls: 'bos-app' });

		const rail = app.createDiv({ cls: 'bos-rail' });
		const fresh = button(rail, 'lucide-plus', 'Новый поиск', 'mod-cta bos-new');
		fresh.addEventListener('click', () => this.home());
		rail.createDiv({ text: 'Дело', cls: 'bos-rail-title' });
		this.tree = rail.createDiv({ cls: 'bos-tree', attr: { role: 'list', 'aria-label': 'Что уже проверено' } });
		const foot = rail.createDiv({ cls: 'bos-rail-foot' });
		tool(foot, 'lucide-image', 'Метаданные фото', () => this.picker.click());
		tool(foot, 'lucide-settings', 'Настройки и ключи', () => this.plugin.openSettings());
		this.clearButton = tool(foot, 'lucide-eraser', 'Очистить дело', () => this.clearCase());

		const main = app.createDiv({ cls: 'bos-main' });
		const top = main.createDiv({ cls: 'bos-top' });
		this.backButton = tool(top, 'lucide-arrow-left', 'Назад', () => this.back());
		const box = top.createDiv({ cls: 'bos-search' });
		icon(box, 'lucide-search', 'bos-lens');
		this.input = box.createEl('input', { type: 'text', attr: { placeholder: 'Сайт, IP, email, @ник, +телефон, кошелёк, подарок или текст', spellcheck: 'false', 'aria-label': 'Что искать' } });
		this.kind = box.createSpan({ cls: 'bos-kind' });
		tool(box, 'lucide-clipboard-paste', 'Вставить из буфера и найти', () => this.paste());
		this.go = button(box, '', 'Найти', 'mod-cta');
		this.narrow = main.createDiv({ cls: 'bos-narrow-case' });
		this.stage = main.createDiv({ cls: 'bos-stage' });
		this.picker = el.createEl('input', { type: 'file', attr: { accept: 'image/jpeg' } });
		this.picker.hide();

		this.input.addEventListener('input', () => this.showKind());
		this.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') this.search(); });
		this.go.addEventListener('click', () => this.search());
		this.picker.addEventListener('change', () => { const f = this.picker.files[0]; this.picker.value = ''; if (f) this.photo(f); });
		el.addEventListener('dragover', (e) => { e.preventDefault(); e.stopPropagation(); });
		el.addEventListener('drop', (e) => { e.preventDefault(); e.stopPropagation(); const f = e.dataTransfer && e.dataTransfer.files[0]; if (f) this.photo(f); });
		this.home();
	}

	async onClose() { for (const e of this.entities.values()) this.forget(e); }
	forget(e) { e.alive = false; if (e.trace && e.trace.trail) e.trace.trail.stopped = true; }

	showKind() {
		const { type } = detect(this.input.value);
		this.kind.setText(type === 'empty' ? '' : KINDS[type].label);
	}
	async paste() {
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
		if (this.welcome) { this.welcome.remove(); this.welcome = null; }
		for (const e of this.entities.values()) e.page.style.display = e === entity ? '' : 'none';
		this.input.value = entity.raw; this.showKind();
		this.backButton.disabled = false;
		this.drawCase();
	}
	back() {
		let key;
		while ((key = this.history_.pop())) { const e = this.entities.get(key); if (e && e !== this.current) { this.current = null; this.show(e); return; } }
		this.home();
	}
	home() {
		this.current = null; this.history_ = []; this.input.value = ''; this.showKind(); this.backButton.disabled = true;
		for (const e of this.entities.values()) e.page.style.display = 'none';
		if (this.welcome) this.welcome.remove();
		const w = this.welcome = this.stage.createDiv({ cls: 'bos-welcome' });
		w.createDiv({ text: 'Что проверяем?', cls: 'bos-welcome-title' });
		w.createDiv({ text: 'Вставьте что угодно в строку сверху: тип определится сам. Всё найденное складывается в «Дело» слева и живёт, пока открыта вкладка.', cls: 'bos-muted' });
		for (const [title, keys] of START_GROUPS) {
			const group = w.createDiv({ cls: 'bos-group' });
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
		this.drawCase();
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
	drawCase() {
		this.tree.empty(); this.narrow.empty();
		this.clearButton.disabled = !this.entities.size;
		if (!this.entities.size) { this.tree.createDiv({ text: 'Пока пусто', cls: 'bos-muted bos-tree-empty' }); return; }
		const all = [...this.entities.values()];
		const walk = (parent, depth) => {
			for (const e of all.filter((x) => x.parent === parent)) {
				const line = this.tree.createDiv({ cls: 'bos-leaf' + (e === this.current ? ' is-here' : ''), attr: { role: 'listitem' } });
				line.style.paddingLeft = 6 + Math.min(depth, 5) * 13 + 'px';
				const open = line.createEl('button', { cls: 'bos-leaf-open', attr: { title: KINDS[e.type].label + ': ' + e.value } });
				icon(open, KINDS[e.type].icon, 'is-' + e.type);
				open.createSpan({ text: trimmed(e.value, 22), cls: 'bos-leaf-name' });
				open.createSpan({ cls: 'bos-dot ' + this.mood(e) });
				open.addEventListener('click', () => this.show(e));
				tool(line, 'lucide-x', 'Убрать из дела', () => this.drop(e));
				walk(e, depth + 1);
			}
		};
		walk(null, 0);
		for (const e of all) {
			const b = this.narrow.createEl('button', { cls: 'bos-chip is-link' + (e === this.current ? ' is-on' : ''), text: trimmed(e.value, 18) });
			b.addEventListener('click', () => this.show(e));
		}
	}
	mood(e) {
		if (e.done < e.total) return 'is-wait';
		const rows = [...e.sections.values()].flatMap((s) => s.data.rows);
		return rows.some((r) => r[3] === 'bad') ? 'is-bad' : rows.some((r) => r[3] === 'warn') ? 'is-warn' : 'is-good';
	}

	// ---------- one subject ----------
	make(key, raw, found, parent) {
		const type = found.type, value_ = found.value;
		const entity = { key, raw, type, value: value_, parent: parent || null, origin: null, alive: true, sections: new Map(), total: 0, done: 0, tab: 'summary', tabs: new Map(), picture: '', ctx: { keys: this.plugin.data.keys } };
		this.entities.set(key, entity);
		// the drawers of rows see the subject they draw for, not whatever happens to be open
		entity.face_ = { subject: value_, plugin: this.plugin, lookup: (t) => this.lookup(t, entity), graph: (rows) => this.graph(rows, entity), trailToBoard: (trail) => this.trailToBoard(trail, entity), saveRows: (title, source, rows) => this.saveRows(entity, title, source, rows) };

		const page = entity.page = this.stage.createDiv({ cls: 'bos-subject-page' });
		const hero = page.createDiv({ cls: 'bos-hero is-' + type });
		entity.avatar = hero.createDiv({ cls: 'bos-subject-face' });
		icon(entity.avatar, KINDS[type].icon, 'bos-subject-icon');
		const words = hero.createDiv({ cls: 'bos-subject-text' });
		words.createDiv({ text: KINDS[type].label, cls: 'bos-eyebrow' });
		value(words, value_, 'bos-name');
		entity.state = words.createDiv({ cls: 'bos-muted' });
		const acts = hero.createDiv({ cls: 'bos-acts' });
		entity.quick = button(acts, 'lucide-corner-down-right', 'Туда же');
		entity.quick.addEventListener('click', () => this.saveSame(entity));
		entity.save = button(acts, 'lucide-save', 'Сохранить…', 'mod-cta');
		entity.save.disabled = true;
		entity.save.addEventListener('click', () => this.saveDialog(entity));
		this.showQuick(entity);
		entity.meter = page.createDiv({ cls: 'bos-progress' }).createSpan();
		entity.originBar = page.createDiv();
		entity.bar = page.createDiv({ cls: 'bos-tabbar', attr: { role: 'tablist' } });
		entity.scroll = page.createDiv({ cls: 'bos-scroll' });
		entity.panes = entity.scroll.createDiv({ cls: 'bos-panes' });

		this.addTab(entity, 'summary', 'Сводка');
		entity.attention = entity.tabs.get('summary').pane.createDiv();
		entity.facts = entity.tabs.get('summary').pane.createDiv();
		entity.next = entity.tabs.get('summary').pane.createDiv();

		if (type === 'photo') return entity;
		if (type === 'ip' && isLocalIp(value_)) { entity.tabs.get('summary').pane.createDiv({ text: 'Это адрес локальной сети: в открытых реестрах о нём ничего нет, никуда он не отправлен.', cls: 'bos-card bos-note' }); this.progress(entity); return entity; }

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

	addTab(entity, id, title) {
		const b = entity.bar.createEl('button', { cls: 'bos-tab', attr: { role: 'tab', 'aria-selected': 'false' } });
		b.createSpan({ text: title });
		const mark = b.createSpan({ cls: 'bos-tab-mark' });
		const pane = entity.panes.createDiv({ cls: 'bos-pane', attr: { role: 'tabpanel' } });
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
	}

	// ---------- blocks of results ----------
	card(entity, tab, title, source, before) {
		const pane = entity.tabs.get(tab).pane;
		const el = pane.createDiv({ cls: 'bos-card' });
		if (before) pane.insertBefore(el, before);
		const head = el.createDiv({ cls: 'bos-head' });
		const fold = head.createEl('button', { cls: 'bos-fold', attr: { 'aria-label': 'Свернуть или развернуть', 'aria-expanded': 'true' } });
		icon(fold, 'lucide-chevron-down', 'bos-chevron');
		fold.createSpan({ text: title, cls: 'bos-title' });
		fold.addEventListener('click', () => fold.setAttribute('aria-expanded', String(!el.classList.toggle('is-folded'))));
		const count = head.createSpan({ cls: 'bos-count' });
		head.createSpan({ text: source, cls: 'bos-src' });
		const tools = head.createDiv({ cls: 'bos-tools' });
		const body = el.createDiv({ cls: 'bos-body' });
		return { el, count, tools, body };
	}

	async section(entity, tab, c, before) {
		const card = this.card(entity, tab, c.title, c.source, before);
		const data = { title: c.title, source: c.source, rows: [], error: '', ready: false };
		const section = { id: c.id, tab, data, card, check: c };
		entity.sections.set(c.title, section);
		entity.tabs.get(tab).sections.push(section);
		entity.total++;
		const load = async () => {
			card.body.empty(); card.tools.empty(); card.count.setText('');
			const wait = card.body.createDiv({ cls: 'bos-wait', attr: { role: 'status', 'aria-label': 'Загружается' } });
			for (let i = 0; i < 3; i++) wait.createDiv();
			data.error = ''; data.rows = []; data.ready = false;
			this.progress(entity);
			let rows = [], error = '';
			try { rows = await c.run(entity.value, entity.ctx); } catch (e) { error = e.message || String(e); }
			if (!entity.alive) return false;
			data.rows = rows; data.error = error; data.ready = true;
			card.body.empty();
			if (error) {
				const line = card.body.createDiv({ cls: 'bos-fail' });
				line.createSpan({ text: 'Не получено: ' + error, cls: 'bos-err' });
				button(line, 'lucide-rotate-cw', 'Повторить').addEventListener('click', async () => { entity.done--; if (await load()) { entity.done++; this.progress(entity); } });
			} else if (!rows.length) { card.body.createDiv({ text: 'Ничего не найдено.', cls: 'bos-muted' }); card.el.classList.add('is-empty'); }
			else {
				const found = c.draw === 'accounts' ? rows.filter((r) => r[1] === STATE.yes).length : c.draw === 'names' ? rows.filter((r) => r[0] === 'Имя').length : rows.length;
				card.count.setText(String(found));
				tool(card.tools, 'lucide-copy', 'Скопировать всё', () => copy(rowsText(rows), c.title));
				(DRAW[c.draw] || drawRows)(card.body, rows, entity.face_);
				if (!entity.picture && this.plugin.data.images !== false) this.showFace(entity, pictureOf(rows));
			}
			tool(card.tools, 'lucide-save', 'Сохранить только этот раздел', () => this.saveDialog(entity, [data]));
			return true;
		};
		if (await load()) { entity.done++; this.progress(entity); }
	}

	showFace(entity, url) {
		if (!url) return;
		entity.picture = url;
		entity.avatar.empty();
		picture(entity.avatar, url, entity.value, 'bos-face', entity.face_);
	}

	// the two groups that touch the checked site wait for a button, each on its own tab
	gate(entity, which) {
		const v = entity.value, tab = entity.tabs.get(which), checks = which === 'site' ? CHECKS.visit : CHECKS.audit;
		const box = tab.pane.createDiv({ cls: 'bos-gate-box' });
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
		const card = this.card(entity, 'search', 'Поисковые запросы', 'открываются в браузере');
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
		entity.meter.style.width = (entity.total ? (100 * entity.done) / entity.total : 100) + '%';
		entity.meter.parentElement.toggleClass('is-done', left <= 0);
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
			const box = entity.attention.createDiv({ cls: 'bos-block' });
			box.createDiv({ text: 'Требует внимания: ' + flagged.length, cls: 'bos-block-title' });
			for (const { s, r } of flagged.slice(0, 8)) {
				const line = box.createEl('button', { cls: 'bos-flag is-' + r[3] });
				line.createSpan({ cls: 'bos-dot is-' + r[3] });
				line.createSpan({ text: s.data.title + ' · ' + r[0], cls: 'bos-flag-where' });
				line.createSpan({ text: r[1], cls: 'bos-flag-what' });
				line.addEventListener('click', () => { this.pickTab(entity, s.tab); s.card.el.classList.remove('is-folded'); s.card.el.scrollIntoView({ block: 'start' }); });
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
			const box = entity.facts.createDiv({ cls: 'bos-block' });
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
		if (entity.tabs.has('trace')) {
			const lead = entity.facts.createEl('button', { cls: 'bos-lead' });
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
			const box = entity.next.createDiv({ cls: 'bos-block' });
			box.createDiv({ text: 'Что проверить дальше', cls: 'bos-block-title' });
			const chips = box.createDiv({ cls: 'bos-nexts' });
			for (const [found, from] of seen) {
				const f = detect(found), b = chips.createEl('button', { cls: 'bos-next', attr: { title: KINDS[f.type].label + ' · из раздела «' + from + '»' } });
				icon(b, KINDS[f.type].icon, 'is-' + f.type);
				b.createSpan({ text: trimmed(found, 30) });
				b.addEventListener('click', () => this.lookup(found, entity));
			}
		}
		if (!flagged.length && !facts.length && !hero && !seen.size && entity.done < entity.total) { const w = entity.facts.createDiv({ cls: 'bos-wait' }); for (let i = 0; i < 3; i++) w.createDiv(); }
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

	async photo(file) {
		const key = 'photo:' + file.name + ':' + file.size + ':' + file.lastModified;
		let entity = this.entities.get(key);
		if (!entity) {
			entity = this.make(key, file.name, { type: 'photo', value: file.name }, null);
			this.addTab(entity, 'main', 'Метаданные');
			this.section(entity, 'main', check('exif', 'Метаданные фото', 'файл читается на этом компьютере', async () => exif(await file.arrayBuffer())));
			this.pickTab(entity, 'main');
		}
		this.show(entity);
	}
}
