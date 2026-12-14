// ---------------------------------------------------------------- following the money
// A chain of transfers: who sent on, hop after hop, after the money had arrived. It is not proof that the same coins
// went further: a wallet mixes what it holds, and inside an exchange the trail ends altogether.
const coinAsset = (symbol, decimals) => ({ id: symbol, symbol, decimals });
const isNative = (a) => (a.id === a.symbol ? 1 : 0);
const TOKEN_WARNING = 'Это токен, а не основная монета сети. Выпустить токен может кто угодно, а мошеннические умеют записывать переводы «от имени» чужого кошелька: сверьте адрес контракта.';
const TRACE_NETWORKS = new Set(['TON', 'Bitcoin', 'Litecoin', 'Ethereum и совместимые сети', 'Tron']);
const walletKey = (coin, a) => (coin === 'Ethereum и совместимые сети' ? a.toLowerCase() : a);

// the same shape for every network: {address, label, scam, cut, list: [{time, in, peer, name, scam, asset, amount, url}]}
// `cut` says that the history shown is only the latest part. An `amount` of null: the ledger does not say who gave how much
function tonLedger(me, events) {
	const list = [];
	for (const m of tonMoves(me, events)) {
		let asset = null, amount = null;
		if (m.type === 'TonTransfer') { asset = coinAsset('TON', 9); amount = m.amount; } else if (m.coin) { asset = m.coin.asset; amount = m.coin.amount; }
		if (asset) list.push({ time: m.time, in: m.in, peer: m.peer, name: m.name, scam: m.scam, asset, amount, url: m.event ? 'https://tonviewer.com/transaction/' + enc(m.event) : tonLink(m.peer) });
	}
	return list;
}
function utxoLedger(coin, a, txs) {
	const asset = coinAsset(UTXO[coin].symbol, 8), list = [], page = coin === 'Bitcoin' ? 'https://blockstream.info/tx/' : 'https://litecoinspace.org/tx/';
	for (const t of txs) {
		const { moves } = utxoFlows(a, [t]);
		for (const m of moves) list.push({ time: (t.status && t.status.block_time) || 0, in: m.in, peer: m.peer, name: '', scam: false, asset, amount: m.in && !m.amount ? null : m.amount, url: page + enc(t.txid) });
	}
	return list;
}
// the free explorers fail now and then: one more try before giving up
const twice = (job) => job().catch(() => sleepFor(1500).then(job));
async function ledger(coin, address, ctx) {
	const own = {};
	if (coin === 'TON') {
		const a = await tonAddress(own, address), account = tonOk(await tonGet('accounts/' + enc(a))), events = tonOk(await tonGet('accounts/' + enc(a) + '/events?limit=100')).events || [];
		return { address: tonFriendly(account.address), label: account.name || '', scam: !!account.is_scam, cut: events.length >= 100, list: tonLedger(account.address, events) };
	}
	if (UTXO[coin]) { const txs = await utxoTxs(own, coin, address); return { address, label: '', scam: false, cut: txs.length >= 100, list: utxoLedger(coin, address, txs) }; }
	if (coin === 'Ethereum и совместимые сети') {
		// only the operations are required; without the label or the token list the chain is still built, and says it is partial
		let partial = false;
		const optional = (job) => job.catch(() => { partial = true; return {}; });
		const [info, txs, tokens] = await Promise.all([optional(get(ETH_API + 'addresses/' + enc(address)).then(expect)), twice(() => { own.txs = null; return ethTxs(own, address); }), optional(get(ETH_API + 'addresses/' + enc(address) + '/token-transfers?type=ERC-20').then(expect))]);
		const list = ethMoves(address, txs).filter((m) => m.amount > 0n).map((m) => ({ time: m.time, in: m.in, peer: m.peer, name: m.name, scam: m.scam, asset: coinAsset('ETH', 18), amount: m.amount, url: 'https://eth.blockscout.com/tx/' + enc(m.id) }));
		for (const t of tokens.items || []) {
			const token = t.token || {}, incoming = String((t.to || {}).hash || '').toLowerCase() === address.toLowerCase(), other = (incoming ? t.from : t.to) || {}, id = token.address_hash || token.address;
			if (!other.hash || !id || other.hash.toLowerCase() === address.toLowerCase()) continue;
			list.push({ time: Math.floor(Date.parse(t.timestamp) / 1000), in: incoming, peer: other.hash, name: other.ens_domain_name || other.name || '', scam: !!other.is_scam, asset: { id, symbol: clip(token.symbol || '?', 16), decimals: Number((t.total && t.total.decimals) || token.decimals || 0) }, amount: BigInt((t.total && t.total.value) || 0), url: 'https://eth.blockscout.com/tx/' + enc(t.transaction_hash || t.tx_hash || '') });
		}
		return { address, label: info.name || info.ens_domain_name || '', scam: !!info.is_scam, cut: partial || (txs || []).length >= 50 || (tokens.items || []).length >= 50, list };
	}
	if (coin === 'Tron') {
		const raw = await tronTransfers(own, address);
		return { address, label: '', scam: false, cut: raw.length >= 50, list: tronMoves(address, raw).map((m) => ({ time: m.time, in: m.in, peer: m.peer, name: m.name, scam: m.scam, asset: { id: m.contract || m.symbol, symbol: m.symbol, decimals: m.decimals }, amount: m.amount, url: 'https://tronscan.org/#/transaction/' + enc(m.id) })) };
	}
	throw new Error('для этой сети цепочка не строится');
}

// coins met in the wallet's history in the wanted direction, the most frequent first
function assetsOf(list, direction) {
	const seen = new Map();
	for (const m of list) if (m.in === (direction === 'in') && m.amount !== 0n) { const a = seen.get(m.asset.id) || { ...m.asset, count: 0 }; a.count++; seen.set(m.asset.id, a); }
	// the network's own coin first: whoever likes can issue a token and flood a wallet with it
	return [...seen.values()].sort((x, y) => isNative(y) - isNative(x) || y.count - x.count);
}

// where one wallet's money went (or came from), by counterparty. `bound`: only after it arrived (before it left)
function flowsOf(list, direction, assetId, bound) {
	const by = new Map();
	for (const m of list) {
		if (m.in !== (direction === 'in') || m.asset.id !== assetId || m.amount === 0n) continue;
		if (bound && (direction === 'in' ? m.time > bound : m.time < bound)) continue;
		let p = by.get(m.peer);
		if (!p) by.set(m.peer, (p = { peer: m.peer, name: '', scam: false, sum: 0n, unknown: 0, items: [], first: m.time, last: m.time }));
		if (m.name) p.name = m.name;
		if (m.scam) p.scam = true;
		if (m.amount === null) p.unknown++; else p.sum += m.amount;
		p.items.push(m); p.first = Math.min(p.first, m.time); p.last = Math.max(p.last, m.time);
	}
	return [...by.values()].sort((x, y) => (y.sum > x.sum ? 1 : y.sum < x.sum ? -1 : y.items.length - x.items.length));
}

const BUSY = 40; // this many different counterparties is how a service looks, not a person
const SERVICE_NAME = /exchange|binance|bybit|okx|huobi|htx|kucoin|mexc|gate\.?io|kraken|coinbase|bitget|whitebit|garantex|fragment|wallet|swap|dex|bridge|mixer|tornado|casino|bank|pay|обмен|биржа/i;

// the chain as a tree grown breadth first from the wallet that was asked about
class MoneyTrail {
	constructor(coin, root, options, load) {
		this.coin = coin;
		this.options = Object.assign({ direction: 'out', asset: '', depth: 3, branches: 4, share: 0.02, limit: 30 }, options);
		this.load = load || ((a) => ledger(coin, a, {}));
		this.ledgers = new Map();
		this.nodes = new Map();
		this.edges = [];
		this.root = this.add(root, 0, null);
		this.asset = null;
		this.stopped = false;
	}
	add(address, depth, parent) {
		const node = { id: walletKey(this.coin, address), address, depth, parent, label: '', scam: false, bound: 0, got: 0n, unknown: 0, stop: '', open: false, hidden: 0, error: '', cut: false };
		this.nodes.set(node.id, node);
		return node;
	}
	history(node) {
		let h = this.ledgers.get(node.id);
		if (!h) { h = this.load(node.address); this.ledgers.set(node.id, h); h.catch(() => this.ledgers.delete(node.id)); }
		return h;
	}
	// adds the next hop under a node; `forced` is the user asking for it by hand
	async expand(node, forced) {
		const { direction, branches, share, limit } = this.options;
		node.error = '';
		let book;
		try { book = await this.history(node); } catch (e) { node.error = e.message || String(e); return []; }
		node.label = node.label || book.label; node.scam = node.scam || book.scam; node.cut = book.cut;
		if (!this.asset) {
			const found = assetsOf(book.list, direction);
			this.asset = found.find((a) => a.id === this.options.asset) || found[0] || null;
		}
		if (!this.asset) { node.open = true; node.stop = 'empty'; return []; }
		if (node !== this.root && !forced && new Set(book.list.map((m) => m.peer)).size >= BUSY) { node.stop = 'busy'; return []; }
		const flows = flowsOf(book.list, direction, this.asset.id, node === this.root ? 0 : node.bound);
		const total = flows.reduce((n, f) => n + f.sum, 0n), least = forced ? 0n : (total * BigInt(Math.round(share * 10000))) / 10000n;
		// small change and dust sent to catch the eye are left out unless the user asks for the whole hop
		const kept = flows.filter((f) => f.unknown || f.sum >= least).slice(0, forced ? branches * 3 : branches);
		node.open = true; node.stop = ''; node.hidden = flows.length - kept.length;
		if (!flows.length) node.stop = book.cut ? 'cut' : 'rest';
		const added = [];
		for (const f of kept) {
			const id = walletKey(this.coin, f.peer);
			let child = this.nodes.get(id);
			if (!child) {
				if (this.nodes.size >= (forced ? limit + 40 : limit)) { node.hidden++; continue; }
				child = this.add(f.peer, node.depth + 1, node);
				child.label = f.name; child.scam = f.scam;
				child.bound = direction === 'in' ? f.last : f.first;
				if (f.name && isService(f.name)) child.stop = 'service';
				added.push(child);
			}
			if (this.edges.some((e) => e.a === node.id && e.b === id)) continue;
			child.got += f.sum; child.unknown += f.unknown;
			this.edges.push({ a: node.id, b: id, sum: f.sum, unknown: f.unknown, count: f.items.length, first: f.first, last: f.last, share: total ? Number((f.sum * 1000n) / total) / 1000 : 0, items: f.items, back: child.parent !== node });
		}
		return added;
	}
	async run(onStep) {
		this.stopped = false;
		const queue = [this.root];
		while (queue.length && !this.stopped) {
			const node = queue.shift();
			if (node.open || node.stop === 'service' || node.depth >= this.options.depth) continue;
			queue.push(...(await this.expand(node, false)));
			if (onStep) onStep(node);
		}
	}
	// from the starting wallet to this one, each hop with its transfers
	chain(id) {
		const path = [];
		for (let n = this.nodes.get(id); n; n = n.parent) path.unshift(n);
		return path.map((node, i) => ({ node, edge: i ? this.edges.find((e) => e.a === path[i - 1].id && e.b === node.id) : null }));
	}
	amount(sum, unknown) {
		const known = this.asset ? units(sum, this.asset.decimals) + ' ' + this.asset.symbol : '0';
		return unknown ? (sum ? known + ' и ещё ' : '') + 'переводов без суммы: ' + unknown : known;
	}
}

const STOP_TEXT = { service: 'помечен как биржа или сервис: дальше деньги смешиваются с чужими', busy: 'очень много контрагентов, похоже на сервис', rest: 'дальше переводов не видно', cut: 'история обрезана: нужных переводов в последней части нет', empty: 'переводов в эту сторону нет' };
// a personal domain like "usesberbank.ton" only contains the word: it has to stand on its own there
function isService(name) {
	if (!/\.(ton|t\.me)$/i.test(name)) return SERVICE_NAME.test(name);
	return name.replace(/\.(ton|t\.me)$/i, '').split(/[^\p{L}]+/u).some((part) => { const m = SERVICE_NAME.exec(part); return !!m && m[0].length === part.length; });
}
const when = (seconds) => (seconds ? new Date(seconds * 1000).toISOString().slice(0, 16).replace('T', ' ') : '—');

// the chain to one wallet as rows, for the note
function chainRows(trail, id) {
	const rows = [];
	if (trail.asset && !isNative(trail.asset)) rows.push(row('Внимание', TOKEN_WARNING + ' ' + trail.asset.id, '', 'warn'));
	for (const { node, edge } of trail.chain(id)) {
		rows.push(row(edge ? 'Шаг ' + node.depth : 'Начало', (node.label ? node.label + ' · ' : '') + node.address, '', node.scam ? 'bad' : undefined));
		if (edge) rows.push(row(trail.options.direction === 'in' ? 'Отсюда пришло' : 'Сюда ушло', trail.amount(edge.sum, edge.unknown) + ' · переводов: ' + edge.count + ' · ' + when(edge.first) + (edge.count > 1 ? ' … ' + when(edge.last) : ''), (edge.items[0] && edge.items[0].url) || ''));
		if (node.stop) rows.push(row('Остановка', STOP_TEXT[node.stop]));
	}
	return rows;
}

// places in a left-to-right drawing: a column per hop, children kept together next to their parent
function trailLayout(trail, w, h, gapX, gapY) {
	const kids = new Map();
	for (const n of trail.nodes.values()) if (n.parent) { let l = kids.get(n.parent.id); if (!l) kids.set(n.parent.id, (l = [])); l.push(n); }
	const at = new Map();
	let next = 0;
	const place = (n) => {
		const own = kids.get(n.id) || [];
		let y;
		if (!own.length) { y = next; next += h + gapY; } else { const ys = own.map(place); y = (ys[0] + ys[ys.length - 1]) / 2; }
		at.set(n.id, { x: n.depth * (w + gapX), y });
		return y;
	};
	place(trail.root);
	let width = 0, height = 0;
	for (const p of at.values()) { width = Math.max(width, p.x + w); height = Math.max(height, p.y + h); }
	return { at, width, height };
}

function trailCards(trail, when_) {
	const spots = trailLayout(trail, 340, 190, 220, 50).at, ids = [...trail.nodes.keys()];
	return ids.map((id, i) => {
		const n = trail.nodes.get(id), p = spots.get(id);
		const title = n === trail.root ? '## Начало цепочки\n\n' : n.label ? '**' + n.label.replace(/[^\p{L}\p{N} ._-]+/gu, ' ').slice(0, 60) + '**\n\n' : '';
		const notes = [n.scam ? 'мошеннический по метке обозревателя' : '', n.stop ? STOP_TEXT[n.stop] : '', n === trail.root ? (trail.options.direction === 'in' ? 'откуда пришли ' : 'куда ушли ') + (trail.asset ? trail.asset.symbol : '') + ' · ' + when_ : ''].filter(Boolean);
		return {
			text: title + code(n.address) + (notes.length ? '\n\n' + notes.join('\n') : ''), w: 340, x: Math.round(p.x), y: Math.round(p.y),
			color: n === trail.root ? '#c98b59' : n.scam ? '#e5484d' : n.stop === 'service' || n.stop === 'busy' ? '#d6b43c' : '',
			// arrows on the board always point the way the money moved
			links: trail.edges.filter((e) => e.b === id).map((e) => ({ from: ids.indexOf(e.a), reverse: trail.options.direction === 'in', label: trail.amount(e.sum, e.unknown) })),
		};
	});
}

// ---------------------------------------------------------------- the chain on screen
const NODE_W = 236, NODE_H = 96, GAP_X = 150, GAP_Y = 18;
const SVG = 'http://www.w3.org/2000/svg';

function drawTrailPanel(parent, entity, view) {
	const coin = coinOf(entity.value);
	if (!TRACE_NETWORKS.has(coin)) { parent.createDiv({ text: 'Для сети ' + coin + ' цепочка пока не строится: нет открытого источника с отправителями и получателями.', cls: 'bx-glass bos-note' }); return; }
	const state = entity.trace || (entity.trace = { direction: 'out', asset: '', depth: 3, branches: 4, trail: null, pick: '' });
	const panel = parent.createDiv({ cls: 'bos-trace' });
	const bar = panel.createDiv({ cls: 'bx-glass bos-trace-bar' });
	const status = panel.createDiv({ cls: 'bos-trace-status', attr: { role: 'status' } });
	const stage = panel.createDiv({ cls: 'bx-glass bos-trace-stage' });
	const detail = panel.createDiv({ cls: 'bx-glass bos-trace-detail' });
	panel.createDiv({ text: 'Это цепочка переводов, а не доказательство, что дальше пошли те же самые деньги: кошелёк смешивает всё, что на нём лежит, а внутри биржи след обрывается. Смотрится только последняя часть истории каждого кошелька.', cls: 'bos-muted bos-foot' });

	const seg = (items, get_, set) => {
		const box = bar.createDiv({ cls: 'bos-segmented', attr: { role: 'group' } });
		for (const [v, label] of items) {
			const b = box.createEl('button', { text: label, cls: v === get_() ? 'is-on' : '', attr: { 'aria-pressed': String(v === get_()) } });
			b.addEventListener('click', () => { set(v); for (const x of box.children) { x.classList.toggle('is-on', x === b); x.setAttribute('aria-pressed', String(x === b)); } });
		}
	};
	const pickOne = (label, items, current, set) => {
		const l = bar.createEl('label', { cls: 'bos-trace-field' }); l.createSpan({ text: label });
		const s = l.createEl('select', { cls: 'dropdown' });
		for (const [v, t] of items) s.createEl('option', { text: t, attr: { value: String(v) } });
		s.value = String(current); s.addEventListener('change', () => set(s.value));
		return s;
	};
	seg([['out', 'Куда ушли'], ['in', 'Откуда пришли']], () => state.direction, (v) => { state.direction = v; state.asset = ''; fillAssets(); });
	const assetSelect = pickOne('Монета', [['', 'самая частая']], '', (v) => { state.asset = v; });
	pickOne('Шагов', [1, 2, 3, 4, 5].map((n) => [n, String(n)]), state.depth, (v) => { state.depth = +v; });
	pickOne('Ветвей', [[2, '2 крупнейшие'], [4, '4 крупнейшие'], [8, '8 крупнейших']], state.branches, (v) => { state.branches = +v; });
	const start = button(bar, 'lucide-route', 'Построить цепочку', 'mod-cta');
	const stop = button(bar, 'lucide-square', 'Стоп');
	stop.style.display = 'none';

	let rootBook = null;
	const loadRoot = () => { if (!rootBook) { rootBook = ledger(coin, entity.value, {}); rootBook.catch(() => { rootBook = null; }); } return rootBook; };
	async function fillAssets() {
		try {
			const book = await loadRoot(), found = assetsOf(book.list, state.direction);
			assetSelect.empty();
			for (const a of found.slice(0, 20)) assetSelect.createEl('option', { text: a.symbol + ' · переводов ' + a.count + (a.id === a.symbol ? '' : ' · ' + short(a.id)), attr: { value: a.id } });
			if (!found.length) assetSelect.createEl('option', { text: 'переводов нет', attr: { value: '' } });
			if (found.some((a) => a.id === state.asset)) assetSelect.value = state.asset; else state.asset = assetSelect.value;
		} catch (e) { status.setText('Историю не получить: ' + e.message); }
	}

	function actions() {
		const trail = state.trail;
		const acts = status.createDiv({ cls: 'bos-trace-actions' });
		const board = button(acts, 'lucide-layout-dashboard', 'Цепочку на доску');
		board.disabled = !boardsReady();
		board.addEventListener('click', async () => {
			board.disabled = true;
			try { await view.trailToBoard(trail, entity); } catch (e) { new Notice('На доску не добавлено: ' + e.message, 6000); }
			board.disabled = false;
		});
		button(acts, 'lucide-copy', 'Скопировать всё').addEventListener('click', () => copy([...trail.nodes.keys()].filter((id) => ![...trail.nodes.values()].some((n) => n.parent && n.parent.id === id)).map((id) => rowsText(chainRows(trail, id))).join('\n\n'), 'Цепочки'));
	}

	function render() {
		const trail = state.trail;
		stage.empty(); detail.empty();
		if (!trail) { stage.createDiv({ text: 'Выберите направление и нажмите «Построить цепочку».', cls: 'bos-trace-empty' }); return; }
		const { at, width, height } = trailLayout(trail, NODE_W, NODE_H, GAP_X, GAP_Y);
		const canvas = stage.createDiv({ cls: 'bos-trace-canvas' });
		canvas.style.width = width + 24 + 'px'; canvas.style.height = height + 24 + 'px';
		const svg = canvas.appendChild(document.createElementNS(SVG, 'svg'));
		svg.setAttribute('width', String(width + 24)); svg.setAttribute('height', String(height + 24));
		const path = new Set(state.pick ? trail.chain(state.pick).map((s) => s.node.id) : []);
		const incoming = trail.options.direction === 'in';
		for (const e of trail.edges) {
			const a = at.get(e.a), b = at.get(e.b), x1 = a.x + NODE_W + 12, y1 = a.y + NODE_H / 2 + 12, x2 = b.x + 12, y2 = b.y + NODE_H / 2 + 12;
			const back = x2 <= x1;
			const on = path.has(e.a) && path.has(e.b) && !e.back;
			const line = svg.appendChild(document.createElementNS(SVG, 'path'));
			line.setAttribute('d', back ? 'M' + (a.x + 12 + NODE_W / 2) + ' ' + (a.y + 12) + ' C ' + (a.x + NODE_W / 2) + ' ' + (a.y - 40) + ' ' + (x2 + NODE_W / 2) + ' ' + (b.y - 40) + ' ' + (x2 + NODE_W / 2) + ' ' + (b.y + 12) : 'M' + x1 + ' ' + y1 + ' C ' + (x1 + GAP_X / 2) + ' ' + y1 + ' ' + (x2 - GAP_X / 2) + ' ' + y2 + ' ' + x2 + ' ' + y2);
			line.setAttribute('class', 'bos-edge' + (on ? ' is-on' : '') + (e.back ? ' is-back' : ''));
			line.setAttribute('stroke-width', String(1.5 + Math.round(e.share * 2)));
			if (!e.back) {
				const flow = svg.appendChild(document.createElementNS(SVG, 'path'));
				flow.setAttribute('d', line.getAttribute('d'));
				flow.setAttribute('class', 'bos-stream' + (incoming ? ' is-in' : '') + (on ? ' is-on' : ''));
			}
			if (!back) {
				const tag = canvas.createDiv({ cls: 'bos-edge-tag' + (on ? ' is-on' : '') });
				tag.style.left = x2 - GAP_X + 8 + 'px'; tag.style.top = y2 - 36 + 'px'; tag.style.width = GAP_X - 16 + 'px';
				tag.createDiv({ text: (incoming ? '← ' : '→ ') + (e.unknown && !e.sum ? 'сумма неизвестна' : units(e.sum, trail.asset.decimals, 4) + ' ' + trail.asset.symbol) });
				tag.createDiv({ text: when(e.first).slice(0, 10) + (e.count > 1 ? ' · ×' + e.count : ''), cls: 'bos-edge-when' });
			}
		}
		for (const n of trail.nodes.values()) {
			const p = at.get(n.id);
			const box = canvas.createDiv({ cls: 'bos-node' + (n === trail.root ? ' is-root' : '') + (n.scam ? ' is-bad' : n.stop === 'service' || n.stop === 'busy' ? ' is-stop' : '') + (path.has(n.id) ? ' is-on' : '') + (state.pick === n.id ? ' is-picked' : ''), attr: { tabindex: '0', role: 'button', 'aria-label': 'Кошелёк ' + n.address } });
			const came = trail.came || (trail.came = new Set());
			if (!came.has(n.id)) { came.add(n.id); box.addClass('is-new'); box.style.animationDelay = n.depth * 120 + 'ms'; }
			box.style.left = p.x + 12 + 'px'; box.style.top = p.y + 12 + 'px'; box.style.width = NODE_W + 'px'; box.style.height = NODE_H + 'px';
			const head = box.createDiv({ cls: 'bos-node-head' });
			picture(head, '', n.label || n.address, 'is-round is-small', view);
			const words = head.createDiv({ cls: 'bos-node-words' });
			words.createDiv({ text: n.label || (n === trail.root ? 'Начало' : 'Кошелёк'), cls: 'bos-node-name' });
			words.createDiv({ text: short(n.address), cls: 'bos-node-address' });
			box.createDiv({ text: n.error ? 'не получено: ' + n.error : n.scam ? 'мошеннический по метке' : n.stop === 'service' ? 'биржа или сервис: стоп' : n.stop === 'busy' ? 'похоже на сервис: стоп' : n.stop ? STOP_TEXT[n.stop] : n.open ? 'раскрыт' + (n.hidden ? ', скрыто ещё: ' + n.hidden : '') : 'не раскрыт', cls: 'bos-node-note', attr: { title: n.stop ? STOP_TEXT[n.stop] : '' } });
			if (!n.open && !n.error) {
				const more = box.createEl('button', { cls: 'bos-node-more', attr: { 'aria-label': 'Раскрыть следующий шаг' } });
				setIcon(more, 'lucide-plus');
				more.addEventListener('click', (ev) => { ev.stopPropagation(); open(n); });
			}
			const choose = () => { state.pick = n.id; const x = stage.scrollLeft, y = stage.scrollTop; render(); stage.scrollLeft = x; stage.scrollTop = y; };
			box.addEventListener('click', choose);
			box.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') choose(); });
		}
		if (state.pick && trail.nodes.has(state.pick)) renderDetail(trail);
		else detail.createDiv({ text: 'Нажмите на кошелёк, чтобы увидеть путь денег до него по шагам.', cls: 'bos-muted' });
	}

	function renderDetail(trail) {
		const node = trail.nodes.get(state.pick), steps = trail.chain(state.pick);
		const head = detail.createDiv({ cls: 'bos-detail-head' });
		head.createDiv({ text: node === trail.root ? 'Начальный кошелёк' : 'Путь до кошелька: шагов ' + (steps.length - 1), cls: 'bos-title' });
		if (!node.open) button(head, 'lucide-plus', 'Раскрыть дальше').addEventListener('click', () => open(node));
		else if (node.hidden) button(head, 'lucide-chevrons-right', 'Показать мелкие').addEventListener('click', () => { trail.options.share = 0; open(node); });
		if (node !== trail.root) button(head, 'lucide-scan-search', 'Проверить кошелёк').addEventListener('click', () => view.lookup(node.address));
		button(head, 'lucide-file-text', 'Путь в заметку…').addEventListener('click', () => view.saveRows('Цепочка до ' + short(node.address), 'цепочка переводов', chainRows(trail, node.id)));
		const list = detail.createDiv({ cls: 'bos-steps' });
		steps.forEach(({ node: n, edge }) => {
			if (edge) {
				const hop = list.createDiv({ cls: 'bos-hop' });
				icon(hop, trail.options.direction === 'in' ? 'lucide-arrow-up' : 'lucide-arrow-down');
				const words = hop.createDiv();
				words.createDiv({ text: trail.amount(edge.sum, edge.unknown) + ' · переводов: ' + edge.count, cls: 'bos-hop-sum' });
				const links = words.createDiv({ cls: 'bos-hop-links' });
				for (const t of edge.items.slice(0, 6)) link(links, when(t.time) + (t.amount === null ? '' : ' · ' + units(t.amount, trail.asset.decimals, 4)), t.url);
				if (edge.items.length > 6) links.createSpan({ text: 'и ещё ' + (edge.items.length - 6), cls: 'bos-muted' });
			}
			const line = list.createDiv({ cls: 'bos-step' + (n.scam ? ' is-bad' : '') });
			picture(line, '', n.label || n.address, 'is-round is-small', view);
			const words = line.createDiv({ cls: 'bos-node-words' });
			if (n.label) words.createDiv({ text: n.label, cls: 'bos-node-name' });
			value(words, n.address);
			if (n.stop) words.createDiv({ text: STOP_TEXT[n.stop], cls: 'bos-muted' });
		});
	}

	function working(on) { start.disabled = on; stop.style.display = on ? '' : 'none'; }
	function report_(text) {
		status.empty();
		status.createSpan({ text });
		if (state.trail && state.trail.asset && !isNative(state.trail.asset)) status.createDiv({ text: TOKEN_WARNING + ' ' + state.trail.asset.id, cls: 'bos-trace-warning' });
		if (state.trail && state.trail.edges.length) actions();
	}
	const summary = () => 'Кошельков: ' + state.trail.nodes.size + ', переводов между ними: ' + state.trail.edges.reduce((n, e) => n + e.count, 0) + (state.trail.asset ? ' · ' + state.trail.asset.symbol : '');

	async function open(node) {
		const trail = state.trail;
		working(true); report_('Раскрываю ' + short(node.address) + '…');
		await trail.expand(node, true);
		if (state.trail !== trail) return;
		state.pick = node.id; working(false); render(); report_(summary());
	}

	start.addEventListener('click', async () => {
		working(true); report_('Получаю историю начального кошелька…');
		const trail = new MoneyTrail(coin, entity.value, { direction: state.direction, asset: state.asset, depth: state.depth, branches: state.branches }, (a) => (a === entity.value ? loadRoot() : ledger(coin, a, {})));
		state.trail = trail; state.pick = '';
		render();
		await trail.run(() => { if (state.trail !== trail) return; render(); report_('Иду по цепочке: кошельков ' + trail.nodes.size + (coin === 'TON' && !KEYS.tonapi ? ' (без ключа TonAPI медленно)' : '') + '…'); });
		if (state.trail !== trail) return;
		working(false); render();
		report_(trail.root.error ? 'Не получено: ' + trail.root.error : (trail.stopped ? 'Остановлено. ' : 'Готово. ') + summary());
	});
	stop.addEventListener('click', () => { if (state.trail) state.trail.stopped = true; });

	render();
	if (state.trail) report_(summary());
	fillAssets();
}
