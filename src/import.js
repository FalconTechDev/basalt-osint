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
		if (!line.trim()) continue;
		const ci = line.indexOf(': ');
		if (ci < 1) continue;
		const key = line.slice(0, ci).trim();
		const val = line.slice(ci + 2).trim();
		if (!val || SKIP_KEYS.has(key.toLowerCase())) continue;
		const isLink = /^https?:\/\//i.test(val);
		rows.push(row(key, val, isLink ? val : '', 'ok'));
	}
	return rows;
}

function parseSocials(lines) {
	// repeated Platform / Имя или ID / Ссылка triplets
	const rows = [];
	let platform = '', name = '', link = '';
	const flush = () => {
		if (platform || name || link) {
			rows.push(row(platform || 'Профиль', name || link, link, 'ok'));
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
			const r = sectionRows(sec.lines);
			if (r.length) result.sections.push({ title: sec.title, rows: r });
		}
	}

	if (!result.subject && result.sections.length) {
		// fallback: use first non-empty value
		const first = result.sections[0].rows[0];
		if (first) result.subject = first[1];
	}

	return result.sections.length ? result : null;
}

// ---------------------------------------------------------------- OSINT check: Sherlock via local bridge
async function sherlockRows(phone) {
	let resp;
	try {
		resp = await requestUrl({ url: 'http://127.0.0.1:7823/search?q=' + encodeURIComponent(phone), method: 'GET', throw: false });
	} catch (e) {
		return [row('Sherlock', 'сервер не запущен — запусти F:\\GithubRepos\\sherlock-bridge\\server.py', '', 'warn')];
	}
	const json = typeof resp.json === 'function' ? await resp.json() : resp.json;
	if (!json || !json.ok) return [row('Ошибка', json && json.error || 'нет ответа', '', 'bad')];
	const data = sherlockToData(json.text);
	if (!data) return [row('Sherlock', 'не удалось разобрать ответ бота', '', 'warn')];
	// flatten all section rows into one list with section prefix
	const out = [];
	for (const sec of data.sections) {
		if (sec.rows.length) {
			out.push(row('── ' + sec.title + ' ──', '', '', 'ok'));
			for (const r of sec.rows) out.push(r);
		}
	}
	return out;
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
