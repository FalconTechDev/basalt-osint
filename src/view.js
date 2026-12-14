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
