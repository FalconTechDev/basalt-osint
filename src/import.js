// ---------------------------------------------------------------- sherlock / osint report import
// Parses .txt reports in === Section === / Key: Value format and opens SaveModal

function parseSherlockTxt(text) {
	// Split into top-level sections by === Title ===
	const lines = text.replace(/\r\n/g, '\n').split('\n');
	const sections = [];
	let cur = null;
	for (const line of lines) {
		const m = line.match(/^===\s+(.+?)\s+===\s*$/);
		if (m) {
			if (cur) sections.push(cur);
			cur = { title: m[1], lines: [] };
		} else if (cur) {
			cur.lines.push(line);
		}
	}
	if (cur) sections.push(cur);
	return sections;
}

const SKIP_KEYS = new Set(['источник записи', 'вид', 'выгрузка сформирована', 'исходный отчёт создан', 'сборка сохранена', 'ссылка на отчёт', 'записей', 'источников в найденных записях']);

function sectionRows(lines) {
	const rows = [];
	for (const line of lines) {
		if (!line.trim() || /^\s{2,}/.test(line)) continue;
		const ci = line.indexOf(': ');
		if (ci < 1) continue;
		const key = line.slice(0, ci).trim();
		const val = line.slice(ci + 2).trim();
		if (!val || SKIP_KEYS.has(key.toLowerCase())) continue;
		const isLink = /^https?:\/\//i.test(val);
		rows.push(row(key, val, isLink ? val : ''));
	}
	return rows;
}

function parseSocials(lines) {
	// repeated Platform / Имя или ID / Ссылка triplets
	const rows = [];
	let platform = '', name = '', link = '';
	const flush = () => {
		if (platform || name || link) {
			rows.push(row(platform || 'Профиль', name || link, link));
			platform = ''; name = ''; link = '';
		}
	};
	for (const line of lines) {
		if (!line.trim()) { flush(); continue; }
		const ci = line.indexOf(': ');
		if (ci < 1) continue;
		const key = line.slice(0, ci).trim().toLowerCase();
		const val = line.slice(ci + 2).trim();
		if (key === 'платформа') { flush(); platform = val; }
		else if (key === 'имя или id профиля') { name = val; }
		else if (key === 'ссылка') { link = val; }
	}
	flush();
	return rows;
}

function sherlockToData(text) {
	const raw = parseSherlockTxt(text);
	if (!raw.length) return null;

	const result = { subject: '', kind: 'phone', sections: [] };

	// Find subject from "Общая сводка"
	const summary = raw.find((s) => s.title === 'Общая сводка');
	if (summary) {
		for (const line of summary.lines) {
			const ci = line.indexOf(': ');
			if (ci < 1) continue;
			const key = line.slice(0, ci).trim().toLowerCase();
			const val = line.slice(ci + 2).trim();
			if ((key === 'телефон' || key === 'email') && !result.subject) result.subject = val;
		}
	}

	// skip: "Об отчёте" (meta noise), "Источники в найденных записях" (just counts)

	// "Общая сводка"
	if (summary) {
		const r = sectionRows(summary.lines);
		if (r.length) result.sections.push({ title: 'Общая сводка', rows: r });
	}

	// "Социальные профили"
	const socials = raw.find((s) => /^Социальные профили/.test(s.title));
	if (socials) {
		const r = parseSocials(socials.lines);
		if (r.length) result.sections.push({ title: 'Социальные профили', rows: r });
	}

	// Individual records after "Записи по источникам"
	const recStart = raw.findIndex((s) => s.title === 'Записи по источникам');
	if (recStart >= 0) {
		for (let i = recStart + 1; i < raw.length; i++) {
			const sec = raw[i];
			// one section holds many records, a blank line apart; each is about its own person
			let block = [];
			const flush = () => { const r = sectionRows(block); if (r.length) result.sections.push({ title: sec.title, rows: r }); block = []; };
			for (const line of sec.lines) { if (line.trim()) block.push(line); else flush(); }
			flush();
		}
	}

	// the main person and those the report links to him, with the ground of the link
	const persons = raw.find((x) => /^Личности/.test(x.title));
	if (persons) for (const line of persons.lines) { const m = /^(.+?)\s*\|\s*Основная личность/i.exec(line); if (m) { result.main = splitName(m[1]); break; } }
	const linked = raw.find((x) => /^Связанные лица/.test(x.title));
	if (linked) {
		result.linked = [];
		for (const line of linked.lines) { const m = /^(\S.*?)\s*\|\s*(.+?)\s*\|\s*Упоминаний/.exec(line); if (m) { const n = splitName(m[1]); if (isFullName(n.name)) result.linked.push({ name: n.name, born: n.born, basis: m[2] }); } }
	}

	if (!result.subject && result.sections.length) {
		// fallback: use first non-empty value
		const first = result.sections[0].rows[0];
		if (first) result.subject = first[1];
	}

	return result.sections.length ? organise(result) : null;
}

// ---------------------------------------------------------------- Sherlock bot modal
const SHERLOCK_URL = 'http://127.0.0.1:7823';

async function sherlockQuery(q) {
	let resp;
	try {
		resp = await requestUrl({ url: SHERLOCK_URL + '/search?q=' + encodeURIComponent(q), method: 'GET' });
	} catch (e) {
		throw new Error('сервер не запущен — запусти F:\\GithubRepos\\sherlock-bridge\\server.py');
	}
	const json = resp.json;
	if (!json || !json.ok) throw new Error(json && json.error || 'нет ответа от бота');
	return json.text;
}

class SherlockModal extends Modal {
	constructor(plugin) { super(plugin.app); this.plugin = plugin; }

	onOpen() {
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Sherlock · @Nebosklon_bot');
		const c = this.contentEl;

		c.createDiv({ text: 'Телефон, email или имя — запрос уйдёт боту @Nebosklon_bot через локальный мост. Запросы платные.', cls: 'bos-muted' });

		const f = c.createDiv({ cls: 'bos-field' });
		f.createDiv({ text: 'Запрос', cls: 'bos-label' });
		const inp = f.createEl('input', { type: 'text', attr: { placeholder: '+79001234567 / email / имя', spellcheck: 'false' } });
		inp.focus();

		const status = c.createDiv({ cls: 'bos-muted', text: '' });

		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		button(foot, '', 'Отмена').addEventListener('click', () => this.close());
		const ok = button(foot, 'lucide-send', 'Отправить', 'mod-cta');

		const run = async () => {
			const q = inp.value.trim();
			if (!q) { new Notice('Введите запрос'); return; }
			ok.disabled = true;
			status.setText('Отправляю боту… ожидаю ответ (до 60 с)');
			try {
				const text = await sherlockQuery(q);
				const data = sherlockToData(text);
				if (!data) throw new Error('не удалось разобрать ответ бота');
				status.setText('');
				this.close();
				new SaveModal(this.plugin, data, null).open();
			} catch (e) {
				status.setText('');
				ok.disabled = false;
				new Notice('Sherlock: ' + e.message, 7000);
			}
		};

		ok.addEventListener('click', run);
		inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
	}

	onClose() { this.contentEl.empty(); }
}

class ImportModal extends Modal {
	constructor(plugin) { super(plugin.app); this.plugin = plugin; }

	onOpen() {
		this.modalEl.addClass('bos-save');
		this.titleEl.setText('Импорт отчёта');
		const c = this.contentEl;
		c.createDiv({ text: 'Загрузите .txt-файл отчёта Sherlock или аналогичного OSINT-инструмента (формат === Раздел === / Ключ: Значение).', cls: 'bos-muted' });
		const foot = c.createDiv({ cls: 'bos-foot-buttons' });
		button(foot, '', 'Отмена').addEventListener('click', () => this.close());
		button(foot, 'lucide-upload', 'Выбрать файл', 'mod-cta').addEventListener('click', () => {
			const inp = document.createElement('input');
			inp.type = 'file';
			inp.accept = '.txt,text/plain';
			inp.addEventListener('change', async () => {
				const f = inp.files[0];
				if (!f) return;
				const text = await f.text();
				const data = sherlockToData(text);
				if (!data || !data.sections.length) { new Notice('Не удалось разобрать файл — проверьте формат', 5000); return; }
				this.close();
				new SaveModal(this.plugin, data, null).open();
			});
			inp.click();
		});
	}

	onClose() { this.contentEl.empty(); }
}
