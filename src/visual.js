// ---------------------------------------------------------------- pictures
// A picture is loaded only from the services the data itself comes from: an address found in somebody's NFT must not
// make this computer visit a server of the stranger who made it.
const IMAGE_HOSTS = [/^nft\.fragment\.com$/, /^cache\.tonapi\.io$/, /(^|\.)telesco\.pe$/, /(^|\.)cdn-telegram\.org$/, /^avatars\.githubusercontent\.com$/, /^(www\.|secure\.|\d\.)?gravatar\.com$/];
function safeImage(url) {
	if (typeof url !== 'string' || url.length > 2000) return '';
	let u; try { u = new URL(url); } catch (e) { return ''; }
	return u.protocol === 'https:' && !u.username && !u.port && IMAGE_HOSTS.some((re) => re.test(u.hostname)) ? u.href : '';
}
// what a row carries for the eye only; notes, cards and the API are made of the row's text
const dress = (r, media) => { r.media = media; return r; };
const short = (a) => (String(a).length > 20 ? String(a).slice(0, 8) + '…' + String(a).slice(-6) : String(a));
const letterOf = (s) => ((String(s || '').match(/[\p{L}\p{N}]/u) || ['•'])[0]).toUpperCase();
const hueOf = (s) => [...String(s)].reduce((n, ch) => (n * 31 + ch.codePointAt(0)) % 360, 7);

// a picture with a coloured letter underneath, which stays when there is no picture or it does not load
function picture(parent, url, label, cls, view) {
	const box = parent.createDiv({ cls: 'bos-pic ' + (cls || '') });
	box.style.setProperty('--hue', String(hueOf(label)));
	box.createSpan({ text: letterOf(label), cls: 'bos-pic-letter', attr: { 'aria-hidden': 'true' } });
	const src = view && view.plugin.data.images === false ? '' : safeImage(url);
	if (src) {
		const img = box.createEl('img', { attr: { alt: '', referrerpolicy: 'no-referrer', loading: 'lazy', decoding: 'async' } });
		img.addEventListener('load', () => box.addClass('is-loaded'));
		img.addEventListener('error', () => img.remove());
		img.src = src;
	}
	return box;
}
function checkButton(parent, target, view) {
	if (target && target !== view.subject) tool(parent, 'lucide-scan-search', 'Проверить ' + target, () => view.lookup(target));
}

// big numbers first, the rest as a table
const TILE_NAMES = new Set(['Остаток', 'Получено всего', 'Отправлено всего', 'Операций', 'Состояние', 'Имя ENS', 'Метка обозревателя', 'Создан', 'Последняя активность', 'Последняя операция', 'Токенов TRC-20']);
function drawStats(body, rows, view) {
	const tiles = rows.filter((r) => TILE_NAMES.has(r[0])), rest = rows.filter((r) => !TILE_NAMES.has(r[0]));
	if (tiles.length) {
		const grid = body.createDiv({ cls: 'bos-stats' });
		for (const r of tiles) {
			const t = grid.createDiv({ cls: 'bos-stat' + (r[0] === 'Остаток' ? ' is-main' : '') });
			t.createDiv({ text: r[0], cls: 'bos-stat-name' });
			value(t, r[1], 'bos-stat-value');
		}
	}
	if (rest.length) drawRows(body, rest, view);
}

const GALLERY = [['all', 'Всё'], ['gift', 'Подарки'], ['username', 'Имена'], ['number', 'Номера'], ['other', 'NFT']];
function drawGallery(body, rows, view) {
	const items = rows.filter((r) => r.media), notes = rows.filter((r) => !r.media);
	if (!items.length) { drawRows(body, rows, view); return; }
	const counts = new Map(); for (const r of items) counts.set(r.media.kind, (counts.get(r.media.kind) || 0) + 1);
	const bar = body.createDiv({ cls: 'bos-gallery-bar' });
	const grid = body.createDiv({ cls: 'bos-gallery' });
	let kind = 'all', query = '', limit = 60;
	let more = null, search = null;
	const draw = () => {
		grid.empty();
		const list = items.filter((r) => (kind === 'all' || r.media.kind === kind) && (!query || r[1].toLowerCase().includes(query)));
		for (const r of list.slice(0, limit)) {
			const m = r.media, tile = grid.createDiv({ cls: 'bos-nft is-' + m.kind + (r[3] ? ' is-' + r[3] : '') });
			picture(tile, m.img, m.title, 'bos-nft-pic', view);
			const info = tile.createDiv({ cls: 'bos-nft-info' });
			info.createDiv({ text: m.title, cls: 'bos-nft-title' });
			for (const [k, v] of (m.traits || []).slice(0, 3)) { const t = info.createDiv({ cls: 'bos-trait' }); t.createSpan({ text: k }); t.createSpan({ text: v }); }
			if (!(m.traits || []).length) info.createDiv({ text: m.sub || '', cls: 'bos-muted' });
			const acts = tile.createDiv({ cls: 'bos-nft-acts' });
			if (r[2]) link(acts, 'открыть', r[2]);
			checkButton(acts, m.target, view);
			tool(acts, 'lucide-copy', 'Скопировать', () => copy(r[1] + (r[2] ? ' ' + r[2] : ''), m.title));
		}
		if (!list.length) grid.createDiv({ text: 'Ничего не подходит.', cls: 'bos-muted' });
		more.style.display = list.length > limit ? '' : 'none';
		more.setText('Показать ещё ' + Math.min(60, list.length - limit));
	};
	if (counts.size > 1) for (const [id, label] of GALLERY) {
		const n = id === 'all' ? items.length : counts.get(id);
		if (!n) continue;
		const b = bar.createEl('button', { text: label + ' ' + n, cls: 'bos-chip is-link' + (id === 'all' ? ' is-on' : ''), attr: { 'data-kind': id } });
		b.addEventListener('click', () => { kind = id; limit = 60; for (const x of bar.querySelectorAll('button')) x.classList.toggle('is-on', x === b); draw(); });
	}
	if (items.length > 12) {
		search = bar.createEl('input', { type: 'text', cls: 'bos-gallery-filter', attr: { placeholder: 'Название, модель, фон', spellcheck: 'false', 'aria-label': 'Фильтр' } });
		search.addEventListener('input', () => { query = search.value.trim().toLowerCase(); limit = 60; draw(); });
	}
	more = body.createEl('button', { cls: 'bos-chip is-link bos-more' });
	more.addEventListener('click', () => { limit += 60; draw(); });
	for (const n of notes) body.createDiv({ text: n[0] + ': ' + n[1], cls: 'bos-muted bos-foot' });
	draw();
}

function drawTokens(body, rows, view) {
	const list = body.createDiv({ cls: 'bos-tokens' });
	for (const r of rows) {
		const m = r.media || { title: r[0], amount: r[1] };
		const line = list.createDiv({ cls: 'bos-token' + (r[3] ? ' is-' + r[3] : '') });
		picture(line, m.img, m.title, 'is-round', view);
		const name = line.createDiv({ cls: 'bos-token-name' });
		name.createDiv({ text: m.title }); if (m.sub) name.createDiv({ text: m.sub, cls: 'bos-muted' });
		value(line, m.amount || r[1], 'bos-token-amount');
		if (r[2]) link(line, 'открыть', r[2]);
	}
}

// who the wallet dealt with: a bar shows how often, two colours which way
function drawPeers(body, rows, view) {
	const peers = rows.filter((r) => r.peer), notes = rows.filter((r) => !r.peer);
	if (!peers.length) { drawRows(body, rows, view); return; }
	const most = Math.max(...peers.map((r) => r.peer.inN + r.peer.outN));
	const list = body.createDiv({ cls: 'bos-people' });
	for (const r of peers) {
		const p = r.peer, line = list.createDiv({ cls: 'bos-peer' + (p.scam ? ' is-bad' : '') });
		picture(line, p.icon, p.name || p.address, 'is-round', view);
		const mid = line.createDiv({ cls: 'bos-peer-mid' });
		const head = mid.createDiv({ cls: 'bos-peer-head' });
		if (p.name) head.createSpan({ text: p.name, cls: 'bos-peer-name' });
		const a = value(head, short(p.address), 'bos-peer-address'); a.setAttribute('title', p.address); a.onclick = (e) => { e.stopImmediatePropagation(); copy(p.address, 'Адрес'); };
		if (p.scam) head.createSpan({ text: 'мошеннический по метке обозревателя', cls: 'bos-badge is-bad' });
		const flow = mid.createDiv({ cls: 'bos-flow' });
		if (p.inN) flow.createSpan({ text: '↓ ' + p.inN + (p.inAmount ? ' · ' + p.inAmount : ''), cls: 'bos-badge is-in', attr: { title: 'получено от него: раз и сумма' } });
		if (p.outN) flow.createSpan({ text: '↑ ' + p.outN + (p.outAmount ? ' · ' + p.outAmount : ''), cls: 'bos-badge is-out', attr: { title: 'отправлено ему: раз и сумма' } });
		const bar = mid.createDiv({ cls: 'bos-meter' });
		bar.createSpan({ cls: 'is-in' }).style.width = (100 * p.inN) / most + '%';
		bar.createSpan({ cls: 'is-out' }).style.width = (100 * p.outN) / most + '%';
		const acts = line.createDiv({ cls: 'bos-peer-acts' });
		checkButton(acts, p.address, view);
		if (r[2]) link(acts, 'открыть', r[2]);
	}
	for (const n of notes) body.createDiv({ text: n[0] + ': ' + n[1], cls: 'bos-muted bos-foot' });
	const graph = button(body.createDiv({ cls: 'bos-peer-actions' }), 'lucide-workflow', 'Граф связей на новую доску');
	if (!boardsReady()) graph.disabled = true;
	graph.addEventListener('click', async () => { graph.disabled = true; try { await view.graph(rows); } catch (e) { new Notice('Граф не создан: ' + e.message, 6000); } graph.disabled = false; });
}

function drawTimeline(body, rows, view) {
	const list = body.createDiv({ cls: 'bos-timeline' });
	let day = '';
	for (const r of rows) {
		const m = r.media;
		if (!m) { list.createDiv({ text: r[0] + ': ' + r[1], cls: 'bos-muted bos-foot' }); continue; }
		const date = String(r[0]).slice(0, 10);
		if (date !== day) { day = date; list.createDiv({ text: date, cls: 'bos-day' }); }
		const line = list.createDiv({ cls: 'bos-op ' + (m.in ? 'is-in' : 'is-out') + (r[3] ? ' is-' + r[3] : '') });
		icon(line, m.in ? 'lucide-arrow-down-left' : 'lucide-arrow-up-right', 'bos-op-arrow');
		const mid = line.createDiv({ cls: 'bos-op-mid' });
		const head = mid.createDiv({ cls: 'bos-op-head' });
		value(head, m.amount, 'bos-op-amount');
		if (m.who) head.createSpan({ text: (m.in ? 'от ' : 'на ') + short(m.who), cls: 'bos-muted', attr: { title: m.who } });
		if (m.comment) mid.createDiv({ text: m.comment, cls: 'bos-op-comment' });
		line.createSpan({ text: String(r[0]).slice(11), cls: 'bos-op-time' });
		const acts = line.createDiv({ cls: 'bos-peer-acts' });
		checkButton(acts, r.seek, view);
		if (r[2]) link(acts, 'открыть', r[2]);
	}
}

function drawGift(body, rows, view) {
	const head = rows.find((r) => r.media && r.media.hero);
	if (!head) { drawRows(body, rows, view); return; }
	const wrap = body.createDiv({ cls: 'bos-gift' });
	picture(wrap, head.media.hero, head[1], 'bos-gift-pic', view);
	const side = wrap.createDiv({ cls: 'bos-gift-side' });
	side.createDiv({ text: head[1], cls: 'bos-gift-title' });
	drawRows(side, rows.filter((r) => r !== head), view);
	if (head[2]) link(side, 'открыть страницу подарка', head[2]);
}

// accounts of a person or a wallet: a face for the profile, names as chips, the rest as a table
function drawPeople(body, rows, view) {
	const face = rows.find((r) => r.media && r.media.avatar !== undefined);
	if (face) {
		const card = body.createDiv({ cls: 'bos-profile' });
		picture(card, face.media.avatar, face.media.title || face[1], 'is-round is-large', view);
		const t = card.createDiv();
		t.createDiv({ text: face.media.title || face[1], cls: 'bos-profile-name' });
		if (face.media.about) t.createDiv({ text: face.media.about, cls: 'bos-muted' });
	}
	const names = rows.filter((r) => r[0] === 'Аккаунт Telegram' && r.seek);
	if (names.length) {
		body.createDiv({ text: names.length > 1 ? 'Имена Telegram: ' + names.length : 'Имя Telegram', cls: 'bos-sub' });
		const grid = body.createDiv({ cls: 'bos-handles' });
		for (const r of names) {
			const chip = grid.createDiv({ cls: 'bos-handle' });
			const how = r[1].split(' · ').slice(1).join(' · ');
			const open = chip.createEl('button', { text: r.seek, cls: 'bos-handle-name', attr: { title: (how ? how + '. ' : '') + 'Проверить этот ник' } });
			open.addEventListener('click', () => view.lookup(r.seek));
			if (r[2]) link(chip, 't.me', r[2]);
		}
		const how = [...new Set(names.map((r) => r[1].split(' · ').slice(1).join(' · ')).filter(Boolean))];
		if (how.length) body.createDiv({ text: 'Откуда известны: ' + how.join('; '), cls: 'bos-muted bos-foot' });
	}
	const rest = rows.filter((r) => r !== face && !names.includes(r));
	if (rest.length) drawRows(body, rest, view);
}

// the picture that stands for the whole result: in the header and, if asked, on the board
function pictureOf(rows) {
	for (const r of rows) if (r.media && (r.media.hero || r.media.avatar)) return safeImage(r.media.hero || r.media.avatar);
	// a wallet has no face of its own: the first gift on it stands in
	for (const r of rows) if (r.media && r.media.kind === 'gift' && safeImage(r.media.img)) return safeImage(r.media.img);
	return '';
}
async function pictureData(url) {
	const src = safeImage(url);
	if (!src) return null;
	const r = await requestUrl({ url: src, throw: false });
	const type = String((r.headers && (r.headers['content-type'] || r.headers['Content-Type'])) || '').split(';')[0].trim().toLowerCase();
	if (r.status !== 200 || !/^image\/(png|jpeg|webp|gif)$/.test(type) || !r.arrayBuffer || r.arrayBuffer.byteLength > 1100000) return null;
	const bytes = new Uint8Array(r.arrayBuffer);
	let text = ''; for (let i = 0; i < bytes.length; i += 32768) text += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768));
	return 'data:' + type + ';base64,' + btoa(text);
}

// ---------------------------------------------------------------- what in a text can be looked up
const FINDABLE = new Set(['domain', 'ip', 'email', 'crypto', 'tx', 'gift', 'phone', 'user']);
function targetsIn(text) {
	const out = new Map();
	const add = (raw) => {
		const s = raw.replace(/^[.:!?*_~#>-]+|[.:!?*_~]+$/g, '');
		if (!s) return;
		const f = detect(s);
		if (!FINDABLE.has(f.type) || (f.type === 'user' && s[0] !== '@') || (f.type === 'ip' && isLocalIp(f.value))) return;
		// "т.д." and the like are not sites
		if (f.type === 'domain' && !/\.([a-z]{2,24}|xn--[a-z0-9-]+)$/i.test(f.value)) return;
		const shown = f.type === 'user' ? '@' + f.value : f.type === 'gift' ? 't.me/nft/' + f.value : f.value;
		if (!out.has(shown)) out.set(shown, { type: f.type, value: shown });
	};
	const source = String(text || '').slice(0, 20000);
	for (const m of source.match(/\+\d[\d ()-]{7,18}\d/g) || []) add(m);
	for (const word of source.split(/[\s,;()<>[\]{}"'`|«»]+/)) { if (out.size >= 15) break; if (word.length > 2 && word[0] !== '+') add(word); }
	return [...out.values()].slice(0, 15);
}
