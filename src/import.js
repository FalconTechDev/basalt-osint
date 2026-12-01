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

function sectionRows(lines) {
	const rows = [];
	for (const line of lines) {
		if (!line.trim()) continue;
		const ci = line.indexOf(': ');
		if (ci < 1) continue;
		const key = line.slice(0, ci).trim();
		const val = line.slice(ci + 2).trim();
		if (!val) continue;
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

	// "Об отчёте" → first section
	const about = raw.find((s) => s.title === 'Об отчёте');
	if (about) {
		const r = sectionRows(about.lines);
		if (r.length) result.sections.push({ title: 'Об отчёте', rows: r });
	}

	// "Общая сводка"
	if (summary) {
		const r = sectionRows(summary.lines);
		if (r.length) result.sections.push({ title: 'Общая сводка', rows: r });
	}

	// "Социальные профили"
	const socials = raw.find((s) => /^Социальные профили/.test(s.title));
	if (socials) {
		const r = parseSocials(socials.lines);
		if (r.length) result.sections.push({ title: socials.title, rows: r });
	}

	// "Источники в найденных записях" — convert to rows list
	const sources = raw.find((s) => s.title === 'Источники в найденных записях');
	if (sources) {
		const r = [];
		for (const line of sources.lines) {
			if (!line.trim()) continue;
			const m = line.match(/^(.+?)\s*—\s*(\d+)\s*запис/);
			if (m) r.push(row(m[1].trim(), m[2] + ' зап.', '', 'ok'));
		}
		if (r.length) result.sections.push({ title: 'Источники', rows: r });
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
