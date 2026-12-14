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
