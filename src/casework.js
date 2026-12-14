// ---------------------------------------------------------------- what a wallet's history says: summary, passing through, hours, safety, comparison, graph
const COIN_OF = { TON: ['TON', 9, 10000000n], Bitcoin: ['BTC', 8, 1000n], Litecoin: ['LTC', 8, 100000n], Tron: ['USDT', 6, 100000n], 'Ethereum и совместимые сети': ['ETH', 18, 100000000000000n] };

// one address has several spellings on TON (EQ…, UQ…, 0:…): labels and matches go by what they stand for
function addressKey(a) {
	const s = String(a || '').trim();
	if (/^[EUk0]Q[A-Za-z0-9_+\/-]{46}$/.test(s)) {
		const b = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
		let hex = ''; for (let i = 2; i < 34; i++) hex += b.charCodeAt(i).toString(16).padStart(2, '0');
		return (b.charCodeAt(1) === 255 ? '-1:' : '0:') + hex;
	}
	return /^(0x|0:|-1:)/i.test(s) ? s.toLowerCase() : s;
}
const labelOf = (labels, a) => (labels && labels[addressKey(a)]) || '';
const named = (labels, peer, name) => { const l = labelOf(labels, peer); return (l ? '[' + l + '] ' : '') + (name ? name + ' · ' : '') + peer; };

// the wallet's history once for all the cards that read it
function bookOf(ctx, coin, v) {
	if (!ctx.book) { ctx.book = ledger(coin, v, ctx); ctx.book.catch(() => { ctx.book = null; }); }
	return ctx.book;
}

// the coin that is counted: the network's own, on Tron the token met most often
function mainMoves(book, coin) {
	const [symbol, decimals, dust] = COIN_OF[coin];
	let id = symbol;
	if (coin === 'Tron') { const n = new Map(); for (const m of book.list) n.set(m.asset.id, (n.get(m.asset.id) || 0) + 1); id = [...n].sort((a, b) => b[1] - a[1])[0]?.[0] || symbol; }
	const all = book.list.filter((m) => m.asset.id === id && m.amount !== null);
	const real = new Set(all.filter((m) => !(m.in && m.amount < dust)).map((m) => m.peer));
	const moves = all.filter((m) => !(m.in && m.amount < dust && !real.has(m.peer))).sort((a, b) => a.time - b.time);
	const first = moves[0];
	return { moves, dust: all.length - moves.length, symbol: first ? first.asset.symbol : symbol, decimals: first ? first.asset.decimals : decimals };
}

function totals(moves, incoming) {
	const by = new Map();
	for (const m of moves) {
		if (m.in !== incoming || !m.peer) continue;
		const p = by.get(m.peer) || { peer: m.peer, name: '', sum: 0n, n: 0 };
		p.sum += m.amount; p.n++; if (m.name) p.name = m.name; by.set(m.peer, p);
	}
	return [...by.values()].sort((a, b) => (b.sum > a.sum ? 1 : b.sum < a.sum ? -1 : 0));
}
const sumOf = (list) => list.reduce((n, p) => n + p.sum, 0n);

// money that came and left again soon: each incoming transfer with the first outgoing one after it
function passes(moves, within) {
	const used = new Set(), out = [];
	for (let i = 0; i < moves.length; i++) {
		const a = moves[i];
		if (!a.in || !a.amount) continue;
		for (let j = i + 1; j < moves.length && moves[j].time - a.time <= within; j++) {
			const b = moves[j];
			// at least half of what came, so that a fee or a small purchase does not count as passing it on
			if (b.in || used.has(j) || b.amount * 2n < a.amount || b.amount > a.amount * 2n) continue;
			used.add(j); out.push({ in: a, out: b, wait: b.time - a.time }); break;
		}
	}
	return out;
}
const spell = (s) => (s < 90 ? s + ' с' : s < 5400 ? Math.round(s / 60) + ' мин' : Math.round(s / 3600) + ' ч');

function briefRows(book, coin, labels) {
	const { moves, dust, symbol, decimals } = mainMoves(book, coin), rows = [];
	const money = (n) => units(n, decimals, 4) + ' ' + symbol;
	if (book.scam) rows.push(row('Внимание', 'обозреватель помечает этот адрес как мошеннический', '', 'bad'));
	if (!moves.length) { rows.push(row('Переводы', 'переводов ' + symbol + ' в прочитанной части истории нет')); return rows; }
	const from = totals(moves, true), to = totals(moves, false), quick = passes(moves, 3600), came = moves.filter((m) => m.in).length;
	rows.push(row('Период', day(moves[0].time) + ' — ' + day(moves[moves.length - 1].time) + (book.cut ? ' (прочитана только последняя часть истории)' : ' (вся история)'), '', book.cut ? 'warn' : undefined));
	rows.push(row('Пришло', money(sumOf(from)) + ' · переводов: ' + came + ' · отправителей: ' + from.length));
	rows.push(row('Ушло', money(sumOf(to)) + ' · переводов: ' + (moves.length - came) + ' · получателей: ' + to.length));
	for (const [title, list] of [['Главный источник', from], ['Главный получатель', to]]) for (const p of list.slice(0, 3)) {
		const r = row(title, named(labels, p.peer, p.name) + ' · ' + money(p.sum) + ' (' + p.n + ')'); r.seek = p.peer; rows.push(r);
	}
	rows.push(row('Что не входит', 'покупки NFT, обмены и переводы токенов в этих суммах не считаются'));
	if (came && quick.length) rows.push(row('Транзит', quick.length + ' из ' + came + ' поступлений ушли дальше в течение часа', '', quick.length * 2 >= came && quick.length > 2 ? 'warn' : undefined));
	if (dust) rows.push(row('Спам', 'мелких переводов от незнакомцев не учтено: ' + dust));
	return rows;
}

function flowRows(book, coin, labels) {
	const { moves, symbol, decimals } = mainMoves(book, coin), money = (n) => units(n, decimals, 4) + ' ' + symbol;
	return passes(moves, 86400).reverse().slice(0, 40).map((p) => {
		const r = row(day(p.in.time), money(p.in.amount) + ' от ' + named(labels, p.in.peer, p.in.name) + ' → через ' + spell(p.wait) + ' ' + money(p.out.amount) + ' на ' + named(labels, p.out.peer, p.out.name), p.out.url, p.wait < 600 ? 'warn' : undefined);
		r.seek = p.out.peer; return r;
	});
}

function hourCounts(moves) {
	const h = Array(24).fill(0);
	// only what the owner sends says when the owner is awake
	for (const m of moves) if (!m.in) h[new Date(m.time * 1000).getUTCHours()]++;
	return h;
}
function hourRows(book, coin) {
	const h = hourCounts(mainMoves(book, coin).moves), total = h.reduce((a, b) => a + b, 0), most = Math.max(...h);
	if (total < 5) return [row('Часы', 'исходящих переводов слишком мало, чтобы судить')];
	let quiet = 0, at = 0;
	for (let s = 0; s < 24; s++) { let n = 0; for (let k = 0; k < 8; k++) n += h[(s + k) % 24]; if (s === 0 || n < quiet) { quiet = n; at = s; } }
	const rows = h.map((n, i) => (n ? row(String(i).padStart(2, '0') + ':00 UTC', '▇'.repeat(Math.max(1, Math.round((20 * n) / most))) + ' ' + n) : null)).filter(Boolean);
	rows.unshift(row('Тише всего', 'с ' + String(at).padStart(2, '0') + ':00 до ' + String((at + 8) % 24).padStart(2, '0') + ':00 UTC (' + quiet + ' из ' + total + '). Если это сон, часовой пояс около UTC' + (((2 - at + 36) % 24) - 12 >= 0 ? '+' : '') + (((2 - at + 36) % 24) - 12) + ' — это только догадка'));
	return rows;
}

// an address that looks like a known one by its ends is the usual way to steal a transfer
const ends = (a) => { const s = String(a); return s.slice(2, 6) + '|' + s.slice(-4); };
function lookalikesOf(address, known) {
	return [...new Set(known)].filter((k) => k && addressKey(k) !== addressKey(address) && ends(k) === ends(address));
}
function safetyRows(address, book, coin, labels, known) {
	const { moves, dust } = mainMoves(book, coin), rows = [], mine = labelOf(labels, address);
	if (mine) rows.push(row('Ваша метка', mine, '', /мошен|scam|обман/i.test(mine) ? 'bad' : undefined));
	if (book.scam) rows.push(row('Обозреватель', 'помечен как мошеннический: не переводите', '', 'bad'));
	const twins = lookalikesOf(address, (known || []).concat(moves.map((m) => m.peer)));
	for (const t of twins) rows.push(row('Похож на другой', 'начало и конец совпадают с ' + t + '. Возможна подмена адреса', '', 'bad'));
	if (!moves.length) rows.push(row('История', 'переводов не было: проверить получателя не по чему', '', 'warn'));
	else {
		const age = (Date.now() / 1000 - moves[0].time) / 86400;
		if (!book.cut && age < 30) rows.push(row('Возраст', 'первый перевод ' + Math.max(0, Math.round(age)) + ' дн. назад', '', 'warn'));
		if (moves.length < 5) rows.push(row('История', 'переводов всего ' + moves.length, '', 'warn'));
	}
	if (dust > 10) rows.push(row('Спам', 'на этот адрес шлют много мелочи (' + dust + '): не копируйте адреса из его истории', '', 'warn'));
	if (!rows.some((r) => r[3])) rows.push(row('Итог', 'явных тревожных признаков нет. Это не гарантия', '', 'ok'));
	return rows;
}

function compareRows(a, bookA, b, bookB, coin, labels) {
	const x = mainMoves(bookA, coin), y = mainMoves(bookB, coin), rows = [];
	const money = (n) => units(n, x.decimals, 4) + ' ' + x.symbol, keys = (moves, incoming) => new Map(totals(moves, incoming).map((p) => [addressKey(p.peer), p]));
	const direct = x.moves.filter((m) => addressKey(m.peer) === addressKey(b));
	if (direct.length) rows.push(row('Напрямую', 'переводов между ними: ' + direct.length, '', 'warn'));
	for (const [title, incoming] of [['Общий источник', true], ['Общий получатель', false]]) {
		const one = keys(x.moves, incoming), two = keys(y.moves, incoming);
		for (const [k, p] of one) if (two.has(k)) { const r = row(title, named(labels, p.peer, p.name) + ' · первому ' + money(p.sum) + ', второму ' + money(two.get(k).sum), '', 'warn'); r.seek = p.peer; rows.push(r); }
	}
	const h = hourCounts(x.moves), g = hourCounts(y.moves), len = (v) => Math.sqrt(v.reduce((n, q) => n + q * q, 0));
	if (len(h) && len(g)) rows.push(row('Часы активности', 'совпадают на ' + Math.round((100 * h.reduce((n, q, i) => n + q * g[i], 0)) / (len(h) * len(g))) + '% (слабый признак: у многих они похожи)'));
	if (!rows.some((r) => r[3])) rows.unshift(row('Итог', 'общих контрагентов в прочитанной истории нет'));
	return rows;
}

// sources on the left, the wallet in the middle, recipients on the right; a deposit address leads on to the service's own wallet
function investigationCards(subject, book, coin, linked, labels, when) {
	const { moves, symbol, decimals } = mainMoves(book, coin), W = 320, STEP = 130;
	const money = (n) => units(n, decimals, 3) + ' ' + symbol;
	const from = totals(moves, true).slice(0, 8), to = totals(moves, false).slice(0, 8), high = Math.max(from.length, to.length, 1);
	const mid = ((high - 1) * STEP) / 2;
	const text = (p, extra) => (labelOf(labels, p.peer) ? '**' + labelOf(labels, p.peer) + '**\n\n' : p.name ? '**' + p.name.replace(/[^\p{L}\p{N} ._@-]+/gu, ' ').slice(0, 40) + '**\n\n' : '') + code(p.peer) + (extra || '');
	const cards = [{ text: '## ' + code(subject) + (labelOf(labels, subject) ? '\n\n' + labelOf(labels, subject) : '') + '\n\nПроверяемый кошелёк · ' + when, w: 400, x: 620, y: mid, color: '#c98b59', links: [] }];
	const at = new Map();
	const span = (p) => (p.n > 1 ? p.n + ' × ' : '') + money(p.sum);
	from.forEach((p, i) => { at.set(addressKey(p.peer), cards.length); cards[0].links.push({ from: cards.length, label: span(p) }); cards.push({ text: text(p), w: W, x: 0, y: i * STEP + ((high - from.length) * STEP) / 2, color: '', links: [] }); });
	const deposits = new Map((linked || []).map((d) => [addressKey(d.address), d]));
	let hot = -1;
	to.forEach((p, i) => {
		const d = deposits.get(addressKey(p.peer)), index = cards.length;
		cards.push({ text: text(p, d ? '\n\nдепозитный адрес' : ''), w: W, x: 1320, y: i * STEP + ((high - to.length) * STEP) / 2, color: d ? '#d6b43c' : '', links: [{ from: 0, label: span(p) }] });
		if (!d) return;
		if (hot < 0) { hot = cards.length; cards.push({ text: '**Общий кошелёк сервиса**\n\n' + code(d.hot), w: W, x: 1940, y: mid, color: '#7a5fd0', links: [] }); }
		cards[hot].links.push({ from: index, label: 'пересылает' });
		for (const s of d.senders.filter((x) => addressKey(x.peer) !== addressKey(subject)).slice(0, 4)) {
			const known = at.get(addressKey(s.peer));
			if (known !== undefined) { cards[index].links.push({ from: known, label: money(s.sum) }); continue; }
			at.set(addressKey(s.peer), cards.length);
			cards[index].links.push({ from: cards.length, label: money(s.sum) });
			cards.push({ text: text(s, '\n\nтот же депозит'), w: W, x: 620, y: high * STEP + 60 + (cards.length % 6) * STEP, color: '#d6b43c', links: [] });
		}
	});
	return cards.slice(0, 200);
}

// ---------------------------------------------------------------- following the names a wallet holds, two steps and no further
const NICK = /^[A-Za-z][A-Za-z0-9_]{3,31}$/;
const mentions = (text) => [...String(text || '').matchAll(/(?:@|t\.me\/)([A-Za-z][A-Za-z0-9_]{3,31})/g)].map((m) => m[1]);

// finds: {from, name, what, url, sure}. `sure` is what the blockchain itself says; the rest only shares a spelling
async function nameWalk(address, read) {
	const finds = [], nicks = new Map(), add = (from, name, what, url, sure) => finds.push({ from, name, what, url, sure: !!sure });
	const want = (nick, from) => { const k = nick.toLowerCase(); if (NICK.test(nick) && !nicks.has(k) && nicks.size < 6) nicks.set(k, { nick, from }); };
	for (const h of await read.names(address)) {
		const domain = /\.ton$/i.test(h);
		add('', domain ? h : '@' + h, domain ? 'домен кошелька' : 'имя Telegram на кошельке', domain ? tonLink(address) : 'https://t.me/' + enc(h), true);
		if (domain) { want(h.slice(0, -4), h); continue; }
		want(h, '@' + h);
		const page = await read.page(h);
		if (!page) continue;
		const about = page.about && !/^You can (contact|view)/i.test(page.about) ? clip(page.about, 200) : '';
		if (page.name || about) add('@' + h, page.name || '—', 'страница t.me/' + h + (about ? ' · «' + about + '»' : ''), 'https://t.me/' + enc(h));
		want(String(page.name || '').trim(), 'название страницы @' + h);
		for (const m of mentions(about)) want(m, 'описание @' + h);
	}
	for (const { nick, from } of nicks.values()) {
		for (const s of await read.sites(nick)) add(from, s.site + ' · ' + nick, 'возможный профиль', s.url);
		const git = await read.github(nick);
		for (const [what, value] of git) add('GitHub · ' + nick, value, 'из профиля GitHub: ' + what, /^https?:/i.test(value) ? value : '');
	}
	return { finds, nicks: [...nicks.values()] };
}

const liveNames = {
	async names(address) {
		const a = enc(address), nfts = await tonGet('accounts/' + a + '/nfts?limit=200&indirect_ownership=true'), back = await tonGet('accounts/' + a + '/dns/backresolve');
		const all = walletNames((nfts.json && nfts.json.nft_items) || []);
		for (const d of (back.json && back.json.domains) || []) all.push(d.replace(/\.t\.me$/i, ''));
		return [...new Set(all)].slice(0, 5);
	},
	async page(user) {
		const r = await get('https://t.me/' + enc(user), { Accept: 'text/html' }).catch(() => null);
		return r && r.status === 200 ? telegramPage(r.text) : null;
	},
	sites: async (nick) => (await pool(SITES.filter((s) => s.n !== 'Telegram'), 8, (s) => checkSite(s, nick))).filter((r) => r.state === 'yes'),
	async github(nick) {
		const r = await get('https://api.github.com/users/' + enc(nick)).catch(() => null), j = r && r.status === 200 && r.json;
		return j ? [['сайт', j.blog], ['Twitter', j.twitter_username && '@' + j.twitter_username], ['о себе', j.bio], ['место', j.location]].filter((x) => x[1]).map(([k, v]) => [k, clip(v, 200)]) : [];
	},
};

function nameRows(walk) {
	const rows = walk.finds.map((f) => row(f.sure ? 'В блокчейне' : 'Возможно', f.name + ' · ' + f.what + (f.from ? ' (нашлось через ' + f.from + ')' : ''), f.url, f.sure ? undefined : 'warn'));
	if (!rows.length) return [row('Итог', 'на кошельке нет открытых имён Telegram и доменов: идти не от чего')];
	rows.push(row('Что это значит', 'Совпадение ника не доказывает, что это тот же человек. Доказаны только строки «В блокчейне»'));
	return rows;
}

function nameCards(address, walk, when) {
	const cards = [{ text: '## ' + code(address) + '\n\nИмена кошелька · ' + when, w: 400, x: 0, y: 0, color: '#c98b59', links: [] }];
	const at = new Map(), rows = [0, 0, 0];
	for (const f of walk.finds.slice(0, 60)) {
		// the column says how far from the wallet the find is
		const owner = f.from ? [...at.entries()].find(([k]) => f.from.includes(k)) : null, depth = !f.from ? 0 : owner && owner[1].depth === 0 ? 1 : 2;
		if (!at.has(f.name)) at.set(f.name, { i: cards.length, depth });
		cards.push({ text: '**' + f.name.replace(/[^\p{L}\p{N} ._@·:\/-]+/gu, ' ').slice(0, 80) + '**\n\n' + code(f.what), w: 320, x: 520 + depth * 440, y: rows[depth]++ * 150, color: f.sure ? '' : '#d6b43c', links: [{ from: owner ? owner[1].i : 0, label: f.sure ? '' : 'возможно' }] });
	}
	return cards;
}
