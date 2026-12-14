// ---------------------------------------------------------------- saving: a note or board cards, wherever the user says
const today = (d) => [d.getFullYear(), d.getMonth() + 1, d.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
const fileName = (s) => String(s).replace(/[\\/:*?"<>|#^[\]\u0000-\u001f]+/g, '_').replace(/^[.\s]+|[.\s]+$/g, '').slice(0, 60) || 'OSINT';
// a folder typed by hand stays inside the vault and out of the hidden folders
const folderPath = (s) => String(s || '').split(/[\\/]+/).map((p) => p.replace(/[:*?"<>|#^[\]\u0000-\u001f]+/g, '_').replace(/^[.\s]+|[.\s]+$/g, '')).filter(Boolean).join('/');
const inFolder = (folder, name) => (folder ? folder + '/' : '') + name;

const vaultFolders = (app) => (app.vault.getAllFolders ? app.vault.getAllFolders() : app.vault.getAllLoadedFiles().filter((f) => f.children)).map((f) => (f.path === '/' ? '' : f.path)).sort((a, b) => a.localeCompare(b, 'ru'));
const vaultFiles = (app, ext) => app.vault.getFiles().filter((f) => f.extension === ext).map((f) => f.path).sort((a, b) => a.localeCompare(b, 'ru'));
const boardsReady = () => !!(window.__bsBoard && window.__bsBoard.append);

async function ensureFolder(app, folder) {
	let at = '';
	for (const part of folder.split('/').filter(Boolean)) {
		at = inFolder(at, part);
		if (!(await app.vault.adapter.exists(at))) await app.vault.createFolder(at);
	}
}
async function freePath(app, folder, name, ext) {
	let path = inFolder(folder, name + '.' + ext);
	for (let n = 2; await app.vault.adapter.exists(path); n++) path = inFolder(folder, name + ' ' + n + '.' + ext);
	return path;
}

// `dest`: { to: 'note'|'board', folder, target ('' = a new file), name, single, attach, open }; `data`: { subject, kind, sections }
async function deliver(app, dest, data) {
	const now = new Date(), when = now.toLocaleString('ru-RU');
	if (dest.to === 'board') {
		if (!boardsReady()) throw new Error('эта версия Basalt не умеет принимать карточки, обновите приложение');
		let path = dest.target, fresh = false;
		if (!path) {
			const folder = folderPath(dest.folder);
			await ensureFolder(app, folder);
			path = await freePath(app, folder, fileName(dest.name || data.subject), 'board');
			await app.vault.create(path, '{}');
			fresh = true;
		} else if (!(await app.vault.adapter.exists(path))) throw new Error('доска «' + path + '» не найдена');
		const graph = !dest.single && data.people && data.people.length > 1;
		const cards = graph ? peopleCards(data, when) : boardCards(data.subject, data.kind, data.sections, when, dest.single);
		if (data.picture && !dest.single && dest.picture !== false) {
			const img = await pictureData(data.picture).catch(() => null);
			if (img) Object.assign(cards[0], { img, ratio: 1 });
		}
		await window.__bsBoard.append(path, cards, { layout: graph ? 'free' : undefined, attach: !fresh && dest.attach, attachTo: !fresh ? dest.attachTo : null, reveal: dest.open, back: dest.back });
		return path;
	}
	let path = dest.target;
	if (path) {
		const file = app.vault.getAbstractFileByPath(path);
		if (!file) throw new Error('заметка «' + path + '» не найдена');
		await app.vault.process(file, (old) => old.replace(/\s*$/, '') + (old.trim() ? '\n\n' : '') + report(data.subject, data.sections, when));
	} else {
		const folder = folderPath(dest.folder);
		await ensureFolder(app, folder);
		path = await freePath(app, folder, fileName(dest.name || data.subject + ' ' + today(now)), 'md');
		await app.vault.create(path, report(data.subject, data.sections, when));
	}
	if (dest.open) await app.workspace.getLeaf('tab').openFile(app.vault.getAbstractFileByPath(path));
	return path;
}
// "saved" with a way to get there
function savedNotice(app, path) {
	const n = new Notice('Сохранено: ' + path, 8000), el = n.noticeEl || n.containerEl;
	if (!el) return;
	const b = el.createEl('button', { text: 'Открыть', cls: 'bos-notice-open' });
	b.addEventListener('click', async (e) => {
		e.stopPropagation(); n.hide();
		const file = app.vault.getAbstractFileByPath(path);
		if (file) await app.workspace.getLeaf('tab').openFile(file);
	});
}

const destLabel = (d) => (d.to === 'board' ? 'доска ' : 'заметка ') + (d.target ? d.target.replace(/\.(md|board)$/, '') : 'новая в ' + (folderPath(d.folder) || 'корне'));

class SaveModal extends Modal {
	constructor(plugin, data, done) { super(plugin.app); this.plugin = plugin; this.data = data; this.done = done; }

	onOpen() {
		const { app } = this, last = this.plugin.data.last || {};
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Куда сохранить');
		const c = this.contentEl;
		const picked = new Set(this.data.sections.map((s, i) => i));
		const dest = { to: last.to === 'board' && boardsReady() ? 'board' : 'note', folder: last.folder === undefined ? 'OSINT' : last.folder, target: '', name: '', single: !!last.single, attach: true, open: last.open !== false };
		if (last.target && app.vault.getAbstractFileByPath(last.target)) dest.target = last.target;

		const tabs = c.createDiv({ cls: 'bos-seg' });
		const form = c.createDiv({ cls: 'bos-form' });
		const field = (label) => { const f = form.createDiv({ cls: 'bos-field' }); f.createDiv({ text: label, cls: 'bos-label' }); return f; };
		const select = (parent, options, value, change) => {
			const el = parent.createEl('select', { cls: 'dropdown' });
			for (const [v, t] of options) el.createEl('option', { text: t, attr: { value: v } });
			el.value = options.some((o) => o[0] === value) ? value : options[0][0];
			el.addEventListener('change', () => change(el.value));
			return el;
		};
		const toggle = (parent, text, value, change) => {
			const l = parent.createEl('label', { cls: 'bos-check' }), i = l.createEl('input', { type: 'checkbox' });
			i.checked = value; l.createSpan({ text }); i.addEventListener('change', () => change(i.checked));
		};

		const draw = () => {
			form.empty();
			const board = dest.to === 'board', ext = board ? 'board' : 'md';
			const files = vaultFiles(app, ext);
			if (dest.target && !files.includes(dest.target)) dest.target = '';
			select(field(board ? 'Доска' : 'Заметка'), [['', board ? '＋ Новая доска' : '＋ Новая заметка'], ...files.map((p) => [p, p.replace(/\.(md|board)$/, '') + (board ? '' : ' — дописать в конец')])], dest.target, (v) => { dest.target = v; draw(); });
			if (!dest.target) {
				const f = field('Папка');
				const input = f.createEl('input', { type: 'text', value: dest.folder, attr: { placeholder: 'корень хранилища; новую подпапку можно вписать: OSINT/сайты', spellcheck: 'false', list: 'bos-folders' } });
				const list = f.createEl('datalist', { attr: { id: 'bos-folders' } });
				for (const p of vaultFolders(app).filter(Boolean)) list.createEl('option', { attr: { value: p } });
				input.addEventListener('input', () => { dest.folder = input.value; });
				const chips = f.createDiv({ cls: 'bos-folder-chips' });
				for (const p of ['', ...vaultFolders(app).filter(Boolean).slice(0, 8)]) chips.createEl('button', { text: p || 'корень', cls: 'bos-chip is-link' }).addEventListener('click', () => { dest.folder = p; input.value = p; });
				const n = field('Название');
				const name = n.createEl('input', { type: 'text', value: dest.name, attr: { placeholder: fileName(this.data.subject + (board ? '' : ' ' + today(new Date()))), spellcheck: 'false' } });
				name.addEventListener('input', () => { dest.name = name.value; });
			}
			if (board) {
				select(field('Вид'), [['', 'Тема и отдельная карточка на каждый раздел, со связями'], ['1', 'Всё в одной карточке']], dest.single ? '1' : '', (v) => { dest.single = v === '1'; });
				if (dest.target && window.__bsBoard.selected(dest.target)) toggle(form, 'Соединить с выделенной на этой доске карточкой', dest.attach, (v) => { dest.attach = v; });
				if (this.data.picture && !dest.single) toggle(form, 'Картинка на главной карточке', dest.picture !== false, (v) => { dest.picture = v; });
			}
			toggle(form, 'Открыть после сохранения', dest.open, (v) => { dest.open = v; });
		};
		for (const [key, name, label] of [['note', 'lucide-file-text', 'В заметку'], ['board', 'lucide-layout-dashboard', 'На доску']]) {
			const b = button(tabs, name, label);
			if (key === 'board' && !boardsReady()) { b.disabled = true; b.setAttribute('title', 'Нужна более новая версия Basalt'); }
			b.toggleClass('is-on', dest.to === key);
			b.addEventListener('click', () => { if (dest.to === key) return; dest.to = key; dest.target = ''; for (const x of tabs.children) x.toggleClass('is-on', x === b); draw(); });
		}
		draw();

		if (this.data.sections.length > 1) {
			const parts = c.createDiv({ cls: 'bos-field' });
			parts.createDiv({ text: 'Что сохранить', cls: 'bos-label' });
			const list = parts.createDiv({ cls: 'bos-parts' });
			this.data.sections.forEach((s, i) => toggle(list, s.title + (s.error ? ' (не получено)' : ' · ' + s.rows.length), true, (v) => { if (v) picked.add(i); else picked.delete(i); }));
		}

		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		button(foot, '', 'Отмена').addEventListener('click', () => this.close());
		const ok = button(foot, 'lucide-check', 'Сохранить', 'mod-cta');
		ok.addEventListener('click', async () => {
			const sections = this.data.sections.filter((s, i) => picked.has(i));
			if (!sections.length) { new Notice('Отметьте хотя бы один раздел'); return; }
			ok.disabled = true;
			try {
				const path = await deliver(app, dest, Object.assign({}, this.data, { sections }));
				// the next "same place" goes into the file that was just made
				await this.plugin.remember(Object.assign({}, dest, { target: path, name: '' }));
				if (dest.open) new Notice('Сохранено: ' + path, 4000); else savedNotice(app, path);
				this.close(); if (this.done) this.done();
			} catch (e) { ok.disabled = false; new Notice('Не сохранено: ' + e.message, 6000); }
		});
	}

	onClose() { this.contentEl.empty(); }
}

const KEY_FIELDS = [
	['urlhaus', 'URLhaus', 'Проверка домена по базе вредоносных адресов. Без ключа этот раздел не работает.', 'https://auth.abuse.ch/'],
	['tonapi', 'TonAPI', 'Кошельки TON и подарки. Необязателен: без него запросы идут по одному в секунду.', 'https://tonconsole.com/'],
	['urlscan', 'urlscan.io', 'Снимки сайта. Необязателен: без него сервис чаще отвечает «слишком много запросов».', 'https://urlscan.io/user/signup'],
	['github', 'GitHub', 'Профили и поиск. Необязателен: поднимает лимит запросов. Хватает токена без каких-либо прав.', 'https://github.com/settings/tokens'],
];

function keyFields(plugin, parent, saved) {
	const values = Object.assign({}, plugin.data.keys);
	for (const [id, title, what, where] of KEY_FIELDS) {
		const f = parent.createDiv({ cls: 'bos-field bos-key' });
		const head = f.createDiv({ cls: 'bos-key-head' });
		head.createSpan({ text: title, cls: 'bos-key-name' });
		head.createSpan({ text: plugin.data.keys[id] ? 'ключ сохранён' : 'не задан', cls: 'bos-key-state' + (plugin.data.keys[id] ? ' is-set' : '') });
		link(head, 'где получить', where);
		f.createDiv({ text: what, cls: 'bos-muted' });
		const line = f.createDiv({ cls: 'bos-key-line' });
		const input = line.createEl('input', { type: 'password', value: values[id] || '', attr: { spellcheck: 'false', autocomplete: 'off', placeholder: 'вставьте ключ', 'aria-label': 'Ключ ' + title } });
		input.addEventListener('input', () => { values[id] = input.value.trim(); });
		tool(line, 'lucide-eye', 'Показать или скрыть', () => { input.type = input.type === 'password' ? 'text' : 'password'; });
	}
	for (const [key, text, on] of [['history', 'Хранить историю поиска (файл history.json в папке расширения, без шифрования)', plugin.data.history !== false], ['quick', 'Быстрая проверка: сначала только главное, остальное по кнопке', !!plugin.data.quick]]) {
		const l = parent.createEl('label', { cls: 'bos-check' }), i = l.createEl('input', { type: 'checkbox' });
		i.checked = on; l.createSpan({ text });
		i.addEventListener('change', async () => { plugin.data[key] = i.checked; await plugin.saveData(plugin.data); });
	}
	const pics = parent.createEl('label', { cls: 'bos-check bos-images' }), box = pics.createEl('input', { type: 'checkbox' });
	box.checked = plugin.data.images !== false;
	pics.createSpan({ text: 'Показывать картинки (NFT, подарки, аватары). Их серверы увидят ваш IP: fragment.com, tonapi.io, Telegram, GitHub, Gravatar' });
	box.addEventListener('change', async () => { plugin.data.images = box.checked; await plugin.saveData(plugin.data); });
	parent.createDiv({ text: 'Ключи лежат без шифрования в data.json расширения внутри хранилища: если оно синхронизируется или раздаётся, они уедут вместе с ним. Каждый ключ отправляется только своему сервису.', cls: 'bos-muted bos-foot' });
	const foot = parent.createDiv({ cls: 'bos-foot-buttons' });
	button(foot, 'lucide-check', 'Сохранить ключи', 'mod-cta').addEventListener('click', async () => {
		const bad = Object.values(values).some((v) => v && !/^[\x21-\x7e]{8,4096}$/.test(v));
		if (bad) { new Notice('В одном из ключей есть пробелы или посторонние знаки'); return; }
		await plugin.saveKeys(values);
		new Notice('Ключи сохранены', 2500);
		if (saved) saved();
	});
}

class KeysModal extends Modal {
	constructor(plugin) { super(plugin.app); this.plugin = plugin; }
	onOpen() {
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Настройки OSINT');
		keyFields(this.plugin, this.contentEl, () => this.close());
	}
	onClose() { this.contentEl.empty(); }
}
