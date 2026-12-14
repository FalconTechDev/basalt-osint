// ---------------------------------------------------------------- blockchains: public ledgers, read only
// What a ledger shows is who sent what to which address and when. Who stands behind an address it does not say:
// a name here is only what the explorer itself has labelled.
const clip = (s, n) => { const t = String(s == null ? '' : s).replace(/\s+/g, ' ').trim(); return t.length > n ? t.slice(0, n) + '…' : t; };
const day = (seconds) => new Date(seconds * 1000).toISOString().slice(0, 16).replace('T', ' ');
// whole units from a string of the smallest ones, without losing digits of big numbers
function units(raw, decimals, places = 6) {
	let n; try { n = BigInt(String(raw).split('.')[0]); } catch (e) { return '0'; }
	const sign = n < 0n ? '-' : ''; if (n < 0n) n = -n;
	const base = 10n ** BigInt(decimals), whole = (n / base).toString(), part = (n % base).toString().padStart(decimals, '0').slice(0, places).replace(/0+$/, '');
	return sign + whole + (part ? '.' + part : '');
}

// who the wallet dealt with: moves are [{peer, name, in, amount (BigInt, smallest units), scam}]
function tally(moves) {
	const by = new Map();
	for (const m of moves) {
		if (!m.peer) continue;
		let p = by.get(m.peer);
		if (!p) by.set(m.peer, (p = { peer: m.peer, name: '', inN: 0, outN: 0, inSum: 0n, outSum: 0n, scam: false }));
		if (m.name) p.name = m.name;
		if (m.icon) p.icon = m.icon;
		if (m.scam) p.scam = true;
		if (m.in) { p.inN++; p.inSum += m.amount; } else { p.outN++; p.outSum += m.amount; }
	}
	return [...by.values()].sort((a, b) => b.inN + b.outN - (a.inN + a.outN) || (b.inSum + b.outSum > a.inSum + a.outSum ? 1 : -1));
}
function peerRows(moves, decimals, symbol, link) {
	return tally(moves).slice(0, 40).map((p) => {
		const parts = [];
		if (p.inN) parts.push('получено от него: ' + p.inN + ' раз, ' + units(p.inSum, decimals) + ' ' + symbol);
		if (p.outN) parts.push('отправлено ему: ' + p.outN + ' раз, ' + units(p.outSum, decimals) + ' ' + symbol);
		const r = row(p.peer, (p.name ? p.name + ' · ' : '') + parts.join('; ') + (p.scam ? ' · помечен обозревателем как мошеннический' : ''), link(p.peer), p.scam ? 'bad' : undefined);
		r.peer = { address: p.peer, name: p.name, scam: p.scam, text: parts.join('; '), icon: p.icon, inN: p.inN, outN: p.outN, inAmount: p.inSum ? units(p.inSum, decimals) + ' ' + symbol : '', outAmount: p.outSum ? units(p.outSum, decimals) + ' ' + symbol : '' };
		return r;
	});
}

// ---------------------------------------------------------------- TON
function crc16(bytes) {
	let crc = 0;
	for (const b of bytes) { crc ^= b << 8; for (let i = 0; i < 8; i++) crc = (crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1) & 0xffff; }
	return crc;
}
// "0:ab12…" as wallets show it (UQ…, the non-bounceable form)
function tonFriendly(raw) {
	const m = /^(-?[01]):([0-9a-fA-F]{64})$/.exec(String(raw || ''));
	if (!m) return String(raw || '');
	const b = new Uint8Array(36);
	b[0] = 0x51; b[1] = m[1] === '-1' ? 0xff : Number(m[1]);
	for (let i = 0; i < 32; i++) b[2 + i] = parseInt(m[2].substr(i * 2, 2), 16);
	const crc = crc16(b.subarray(0, 34));
	b[34] = crc >> 8; b[35] = crc & 255;
	return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_');
}
const tonLink = (a) => 'https://tonviewer.com/' + enc(a);

// without a key TonAPI allows about one request a second: they go one after another
let tonLine = Promise.resolve(), tonLast = 0;
const sleepFor = (ms) => new Promise((r) => setTimeout(r, ms));
function tonGet(path) {
	const job = tonLine.then(async () => {
		for (let attempt = 0; ; attempt++) {
			const gap = (KEYS.tonapi ? 150 : 1150) - (Date.now() - tonLast);
			if (gap > 0) await sleepFor(gap);
			const r = await get('https://tonapi.io/v2/' + path);
			tonLast = Date.now();
			if (r.status !== 429 || attempt >= 3) return r;
			await sleepFor(1500 * (attempt + 1));
		}
	});
	tonLine = job.catch(() => {});
	return job;
}
// the address behind what was typed (a .ton name is looked up), once per search
function tonAddress(ctx, v) {
	if (!/\.ton$/i.test(v)) return Promise.resolve(v);
	if (!ctx.ton) {
		ctx.ton = tonGet('dns/' + enc(v.toLowerCase()) + '/resolve').then((r) => {
			const a = r.json && r.json.wallet && r.json.wallet.address;
			if (!a) throw new Error(r.status === 404 ? 'такого .ton-имени нет' : 'имя не ведёт к кошельку');
			return typeof a === 'string' ? a : a.address;
		});
		ctx.ton.catch(() => { ctx.ton = null; });
	}
	return ctx.ton;
}
const tonOk = (r) => { if (r.status === 404) throw new Error('такого адреса TonAPI не знает'); return expect(r); };

async function tonAccountRows(ctx, v) {
	const a = await tonAddress(ctx, v), j = tonOk(await tonGet('accounts/' + enc(a))), rows = [];
	const add = (k, val, l, level) => { if (val) rows.push(row(k, val, l, level)); };
	if (j.is_scam) add('Внимание', 'TonAPI помечает этот адрес как мошеннический', '', 'bad');
	add('Адрес', tonFriendly(j.address), tonLink(j.address));
	add('Служебная запись', j.address);
	add('Метка обозревателя', j.name);
	add('Остаток', units(j.balance, 9) + ' TON');
	add('Состояние', j.status);
	add('Тип', (j.interfaces || []).join(', ') || (j.is_wallet ? 'кошелёк' : ''));
	add('Последняя активность', j.last_activity && day(j.last_activity));
	const names = await tonGet('accounts/' + enc(a) + '/dns/backresolve');
	for (const d of (names.json && names.json.domains) || []) add('Имя в сети', d);
	return rows;
}
async function tonTokenRows(ctx, v) {
	const j = tonOk(await tonGet('accounts/' + enc(await tonAddress(ctx, v)) + '/jettons'));
	return (j.balances || []).filter((b) => b.balance !== '0').slice(0, 100).map((b) => {
		const t = b.jetton || {}, doubt = t.verification === 'blacklist';
		const amount = units(b.balance, t.decimals === undefined ? 9 : t.decimals), marks = doubt ? ' · в чёрном списке' : t.verification === 'whitelist' ? ' · проверенный' : '';
		return dress(row(clip(t.symbol || t.name || '?', 24), amount + ' · ' + clip(t.name, 60) + marks, tonLink(t.address), doubt ? 'bad' : undefined), { img: t.image, title: clip(t.symbol || t.name || '?', 24), sub: clip(t.name, 60) + marks, amount });
	});
}

// Telegram keeps three kinds of things on TON: collectible gifts, user names and anonymous numbers
const traits = (meta) => ((meta && meta.attributes) || []).map((x) => x.trait_type + ': ' + x.value).join(' · ');
const giftSlug = (name) => { const m = /^(.+?)\s*#(\d+)$/.exec(String(name || '')); return m ? m[1].replace(/[^A-Za-z0-9]/g, '') + '-' + m[2] : ''; };
function nftKind(item) {
	const meta = item.metadata || {}, col = (item.collection && item.collection.name) || '';
	if (/nft\.fragment\.com\/gift\//i.test(String(meta.image || '') + String(meta.lottie || '')) && giftSlug(meta.name)) return 'gift';
	if (/telegram usernames/i.test(col)) return 'username';
	if (/anonymous telegram numbers/i.test(col)) return 'number';
	return 'other';
}
function nftRows(items) {
	const order = { gift: 0, username: 1, number: 2, other: 3 };
	const label = { gift: 'Подарок Telegram', username: 'Имя Telegram', number: 'Анонимный номер', other: 'NFT' };
	return items.map((it) => ({ it, kind: nftKind(it) })).sort((a, b) => order[a.kind] - order[b.kind]).map(({ it, kind }) => {
		const meta = it.metadata || {}, name = clip(meta.name || it.dns || 'без названия', 80), col = (it.collection && it.collection.name) || '';
		const doubt = it.trust === 'blacklist';
		const text = name + (kind === 'gift' ? ' · ' + traits(meta) : kind === 'other' && col ? ' · коллекция ' + clip(col, 50) : '') + (it.sale ? ' · выставлен на продажу' : '') + (doubt ? ' · в чёрном списке (часто это рекламная рассылка)' : '');
		const preview = (it.previews || []).find((p) => p.resolution === '500x500') || (it.previews || [])[1];
		const handle = kind === 'username' ? '@' + String(meta.name || it.dns || '').replace(/^@/, '').replace(/\.t\.me$/i, '') : '';
		return dress(row(label[kind], text, kind === 'gift' ? 'https://t.me/nft/' + giftSlug(meta.name) : tonLink(it.address), doubt ? 'warn' : undefined),
			{ kind, img: (preview && preview.url) || meta.image, title: name, sub: kind === 'other' ? clip(col, 40) : label[kind], traits: kind === 'gift' ? (meta.attributes || []).map((x) => [String(x.trait_type), String(x.value)]) : [], target: kind === 'gift' ? 't.me/nft/' + giftSlug(meta.name) : /^@[A-Za-z][A-Za-z0-9_]{3,31}$/.test(handle) ? handle : '' });
	});
}
async function tonNftRows(ctx, v) {
	const a = enc(await tonAddress(ctx, v)), all = [];
	for (let offset = 0; offset < 600; offset += 200) {
		const j = tonOk(await tonGet('accounts/' + a + '/nfts?limit=200&offset=' + offset + '&indirect_ownership=true'));
		all.push(...(j.nft_items || []));
		if ((j.nft_items || []).length < 200) break;
	}
	const rows = nftRows(all), gifts = all.filter((i) => nftKind(i) === 'gift').length;
	if (all.length) rows.unshift(row('Всего', all.length + (all.length >= 600 ? '+' : '') + ', из них подарков Telegram: ' + gifts));
	return rows;
}

// the history, up to TON_PAGES hundreds of operations, fetched once for all cards
const TON_PAGES = 6;
function tonEvents(ctx, v) {
	if (!ctx.events) {
		ctx.events = (async () => {
			const a = await tonAddress(ctx, v), account = tonOk(await tonGet('accounts/' + enc(a))), events = [];
			let before = '';
			for (let page = 0; page < TON_PAGES; page++) {
				const j = tonOk(await tonGet('accounts/' + enc(a) + '/events?limit=100' + before));
				events.push(...(j.events || []));
				if ((j.events || []).length < 100 || !j.next_from) return { me: account.address, account, events, cut: false };
				before = '&before_lt=' + enc(String(j.next_from));
			}
			return { me: account.address, account, events, cut: true };
		})();
		ctx.events.catch(() => { ctx.events = null; });
	}
	return ctx.events;
}
function tonMoves(me, events) {
	const moves = [];
	for (const e of events) for (const act of e.actions || []) {
		const body = act[act.type] || {}, from = body.sender, to = body.recipient;
		if (!from || !to || act.status === 'failed') continue;
		const incoming = to.address === me, other = incoming ? from : to;
		if (other.address === me) continue;
		moves.push({ time: e.timestamp, type: act.type, in: incoming, peer: tonFriendly(other.address), name: other.name || '', icon: other.icon || '', scam: !!(other.is_scam || e.is_scam), amount: act.type === 'TonTransfer' ? BigInt(body.amount || 0) : 0n, jetton: act.type === 'JettonTransfer' && body.jetton ? units(body.amount || 0, body.jetton.decimals === undefined ? 9 : body.jetton.decimals) + ' ' + clip(body.jetton.symbol, 16) : '', item: act.type === 'NftItemTransfer' ? tonFriendly(body.nft) : '', event: e.event_id || '', coin: act.type === 'JettonTransfer' && body.jetton ? { amount: BigInt(body.amount || 0), asset: { id: body.jetton.address || body.jetton.symbol, symbol: clip(body.jetton.symbol, 16), decimals: body.jetton.decimals === undefined ? 9 : body.jetton.decimals } } : null, comment: body.comment || '' });
	}
	return moves;
}
// strangers send fractions of a coin to get their advertisement or their look-alike address into the history
const DUST = 10000000n;
const isDust = (m) => m.in && m.type === 'TonTransfer' && m.amount < DUST;
function withoutDust(moves) {
	const real = new Set(moves.filter((m) => !isDust(m)).map((m) => m.peer));
	const kept = moves.filter((m) => !isDust(m) || real.has(m.peer));
	return { kept, hidden: moves.length - kept.length, senders: new Set(moves.filter((m) => isDust(m) && !real.has(m.peer)).map((m) => m.peer)).size };
}
const dustRow = (d) => row('Спам', 'скрыто мелких переводов: ' + d.hidden + ' от ' + d.senders + ' отправителей (меньше 0,01 TON). Не копируйте адреса из них');

// an address that only takes money and passes all of it to one other wallet: how services give each client an address of their own
function depositOf(address, moves) {
	const coins = moves.filter((m) => m.type === 'TonTransfer' && !isDust(m));
	const got = coins.filter((m) => m.in).reduce((n, m) => n + m.amount, 0n);
	const out = coins.filter((m) => !m.in && m.amount >= 50000000n);
	const targets = [...new Set(out.map((m) => m.peer))];
	if (!got || targets.length !== 1) return null;
	const sent = out.reduce((n, m) => n + m.amount, 0n);
	if (sent * 10n < got * 9n) return null;
	const senders = new Map();
	for (const m of coins) if (m.in && m.amount >= 500000000n && m.peer !== address) { const s = senders.get(m.peer) || { peer: m.peer, name: m.name, sum: 0n }; s.sum += m.amount; senders.set(m.peer, s); }
	return { address, hot: targets[0], hotName: out[0].name, senders: [...senders.values()] };
}
async function tonDeposits(ctx, v) {
	const { me, events } = await tonEvents(ctx, v), found = [];
	const paid = tally(withoutDust(tonMoves(me, events)).kept).filter((p) => p.outSum >= 500000000n && !p.scam).sort((a, b) => (b.outSum > a.outSum ? 1 : -1)).slice(0, 6);
	for (const p of paid) {
		const account = tonOk(await tonGet('accounts/' + enc(p.peer))), theirs = tonOk(await tonGet('accounts/' + enc(p.peer) + '/events?limit=100')).events || [];
		// a wallet with a long history is a person or a service of its own, not an address made for one client
		if (theirs.length >= 100) continue;
		const d = depositOf(p.peer, tonMoves(account.address, theirs));
		if (d) found.push(d);
	}
	return found;
}
async function tonLinkedRows(ctx, v) {
	const self = tonFriendly((await tonEvents(ctx, v)).me), rows = [];
	for (const d of await tonDeposits(ctx, v)) {
		rows.push(row('Депозитный адрес', d.address + ' · всё пересылает на ' + (d.hotName || d.hot), tonLink(d.address), 'warn'));
		for (const s of d.senders.filter((x) => x.peer !== self)) {
			const r = row('Пополняет тот же адрес', (s.name ? s.name + ' · ' : '') + s.peer + ' · ' + units(s.sum, 9) + ' TON', tonLink(s.peer), 'warn');
			r.seek = s.peer;
			rows.push(r);
		}
	}
	if (rows.length) rows.push(row('Что это значит', 'Кошельки, пополняющие один депозитный адрес, скорее всего ведут к одному счёту в сервисе. Это признак, а не доказательство'));
	return rows;
}
async function tonHistoryRows(ctx, v) {
	const { me, events } = await tonEvents(ctx, v), d = withoutDust(tonMoves(me, events));
	const rows = d.kept.slice(0, 300).map((m) => {
		const what = m.type === 'TonTransfer' ? units(m.amount, 9) + ' TON' : m.jetton || (m.item ? 'NFT ' + short(m.item) : m.type);
		const r = row(day(m.time), (m.in ? '← получено ' : '→ отправлено ') + what + (m.in ? ' от ' : ' на ') + (m.name || m.peer) + (m.comment ? ' · «' + clip(m.comment, 90) + '»' : ''), tonLink(m.peer), m.scam ? 'warn' : undefined);
		r.seek = m.peer;
		return dress(r, { in: m.in, amount: what, who: m.name || m.peer, comment: clip(m.comment, 140) });
	});
	return d.hidden ? rows.concat([dustRow(d)]) : rows;
}
async function tonPeerRows(ctx, v) {
	const { me, events } = await tonEvents(ctx, v), d = withoutDust(tonMoves(me, events));
	const rows = peerRows(d.kept, 9, 'TON', tonLink);
	return d.hidden ? rows.concat([dustRow(d)]) : rows;
}

// ---------------------------------------------------------------- Telegram gifts by their public page
const plain = (html) => String(html).replace(/<mark>/g, ' (').replace(/<\/mark>/g, ')').replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&nbsp;| /g, ' ').replace(/\s+/g, ' ').trim();
const GIFT_FIELDS = { Owner: 'Владелец', Model: 'Модель', Backdrop: 'Фон', Symbol: 'Символ', Quantity: 'Выпущено', 'Original Details': 'Как подарен', Value: 'Оценка', Availability: 'Наличие', 'Gifted by': 'Подарил', 'Hosted on': 'Хранится' };
function giftPage(html, slug) {
	const title = (/<meta property="og:title" content="([^"]*)"/.exec(html) || [])[1];
	const rows = [];
	for (const m of html.matchAll(/<tr>\s*<th>([\s\S]*?)<\/th>\s*<td[^>]*>([\s\S]*?)<\/td>/g)) {
		const key = plain(m[1]), text = plain(m[2]);
		if (!text) continue;
		const href = (/href="(https:\/\/(?:t\.me|tonviewer\.com|tonscan\.org)\/[^"\s<>]+)"/.exec(m[2]) || [])[1];
		const r = row(GIFT_FIELDS[key] || key, text, href);
		const address = (/(?:tonviewer\.com|tonscan\.org\/address)\/([EU]Q[A-Za-z0-9_-]{46})/.exec(m[2]) || [])[1];
		if (address) r.seek = address;
		rows.push(r);
	}
	return rows.length ? [dress(row('Подарок', plain(title || slug), 'https://t.me/nft/' + slug), { hero: 'https://nft.fragment.com/gift/' + enc(slug.toLowerCase()) + '.webp' }), ...rows] : [];
}
// the page is fetched once for both cards
function giftRows(ctx, slug) {
	if (!ctx.gift) {
		ctx.gift = get('https://t.me/nft/' + enc(slug), { Accept: 'text/html' }).then((r) => { if (r.status !== 200) throw badAnswer(r.status); return giftPage(r.text, slug); });
		ctx.gift.catch(() => { ctx.gift = null; });
	}
	return ctx.gift;
}

// What the page itself says about the owner: a linked account, a Telegram name kept on TON, a wallet, or only a shown name
function ownerOf(rows) {
	const r = rows.find((x) => x[0] === 'Владелец');
	if (!r) return null;
	const text = r[1].trim(), linked = /^https:\/\/t\.me\/([A-Za-z][A-Za-z0-9_]{3,31})\/?$/.exec(r[2] || ''), named = /^([a-z][a-z0-9_]{3,31})\.t\.me$/i.exec(text);
	if (linked) return { kind: 'account', user: linked[1], shown: text };
	if (named) return { kind: 'tonname', user: named[1], shown: text };
	if (coinOf(text) === 'TON') return { kind: 'wallet', address: text, shown: text };
	if (r.seek && coinOf(r.seek) === 'TON') return { kind: 'wallet', address: r.seek, shown: text };
	return { kind: 'shown', shown: text };
}
// the public page of a Telegram name: what anyone sees by opening t.me/name
function telegramPage(html) {
	if (!/class="tgme_page_title"/.test(html)) return null;
	const meta = (n) => plain((new RegExp('<meta property="og:' + n + '" content="([^"]*)"').exec(html) || [])[1] || '');
	return { name: meta('title'), about: meta('description'), image: meta('image') };
}
function accountRow(user, how) {
	const r = row('Аккаунт Telegram', '@' + user + (how ? ' · ' + how : ''), 'https://t.me/' + enc(user));
	r.seek = '@' + user;
	return r;
}
async function profileRows(user) {
	const r = await get('https://t.me/' + enc(user), { Accept: 'text/html' }).catch(() => null);
	const page = r && r.status === 200 ? telegramPage(r.text) : null;
	if (!page) return [row('Открытый профиль', 'страница t.me/' + user + ' ничего не показывает')];
	const about = page.about && !/^You can (contact|view)/i.test(page.about) ? clip(page.about, 300) : '';
	const rows = [dress(row('Имя в профиле', page.name || '—'), { avatar: page.image || '', title: page.name || '@' + user, about })];
	if (about) rows.push(row('О себе', about));
	return rows;
}
// Telegram names that lie on a wallet as its property, found among its NFTs
function walletNames(items) {
	return items.filter((i) => nftKind(i) === 'username').map((i) => String((i.metadata && i.metadata.name) || i.dns || '').replace(/^@/, '').replace(/\.t\.me$/i, '')).filter((n) => /^[A-Za-z][A-Za-z0-9_]{3,31}$/.test(n));
}
async function walletAccountRows(address) {
	const j = tonOk(await tonGet('accounts/' + enc(address))), friendly = tonFriendly(j.address);
	const wallet = row('Кошелёк владельца', (j.name ? j.name + ' · ' : '') + friendly, tonLink(friendly));
	wallet.seek = friendly;
	const rows = [wallet], seen = new Set();
	const add = (user, how) => { if (!seen.has(user.toLowerCase())) { seen.add(user.toLowerCase()); rows.push(accountRow(user, how)); } };
	const label = /^([a-z][a-z0-9_]{3,31})\.t\.me$/i.exec(j.name || '');
	if (label) add(label[1], 'кошелёк подписан этим именем');
	const [back, nfts] = [await tonGet('accounts/' + enc(address) + '/dns/backresolve'), await tonGet('accounts/' + enc(address) + '/nfts?limit=200&indirect_ownership=true')];
	const items = (nfts.json && nfts.json.nft_items) || [];
	for (const name of walletNames(items).slice(0, 30)) add(name, 'имя лежит на этом кошельке');
	for (const d of ((back.json && back.json.domains) || []).slice(0, 20)) {
		const t = /^([a-z][a-z0-9_]{3,31})\.t\.me$/i.exec(d);
		if (t) add(t[1], 'имя ведёт на этот кошелёк'); else rows.push(row('Домен', d));
	}
	const gifts = items.filter((i) => nftKind(i) === 'gift').length;
	if (gifts) rows.push(row('Подарков на кошельке', gifts + (items.length >= 200 ? ' среди первых 200 NFT' : '')));
	if (!seen.size) rows.push(row('Аккаунт Telegram', 'на кошельке нет открытых имён Telegram: по нему аккаунт не узнать'));
	return rows;
}
async function giftOwnerRows(ctx, slug) {
	const owner = ownerOf(await giftRows(ctx, slug));
	if (!owner) return [];
	if (owner.kind === 'shown') return [row('Показано на странице', owner.shown), row('Аккаунт Telegram', 'страница подарка не даёт ни ссылки, ни кошелька. По одному имени аккаунт не определить: тёзок много')];
	if (owner.kind === 'account') return [accountRow(owner.user, 'ссылка со страницы подарка'), ...(await profileRows(owner.user))];
	if (owner.kind === 'wallet') {
		const rows = await walletAccountRows(owner.address), first = rows.find((r) => r[0] === 'Аккаунт Telegram' && r.seek);
		return first ? [...rows, ...(await profileRows(first.seek.slice(1))), row('Что это значит', 'имя на кошельке обычно принадлежит его хозяину, но это не доказывает, кто пользуется аккаунтом: имя можно купить и не привязать')] : rows;
	}
	const head = [accountRow(owner.user, 'так владелец записан на странице подарка'), ...(await profileRows(owner.user))];
	const resolved = await tonGet('dns/' + enc(owner.user.toLowerCase() + '.t.me') + '/resolve').catch(() => null);
	const raw = resolved && resolved.json && resolved.json.wallet && resolved.json.wallet.address;
	if (!raw) return [...head, row('Кошелёк владельца', 'по имени не найден')];
	const rest = (await walletAccountRows(typeof raw === 'string' ? raw : raw.address)).filter((r) => String(r.seek || '').toLowerCase() !== '@' + owner.user.toLowerCase());
	return [...head, ...rest.filter((r) => !/нет открытых имён/.test(r[1]))];
}
const giftLinkRows = (slug) => { const name = slug.split('-')[0]; return [row('Картинка', 'открыть изображение подарка', 'https://nft.fragment.com/gift/' + enc(slug.toLowerCase()) + '.webp'), row('Соседние номера', name + '-1, ' + name + '-2 …: измените номер в строке поиска'), row('Рынок', 'подарки на Fragment', 'https://fragment.com/gifts')]; };

// ---------------------------------------------------------------- Bitcoin and Litecoin
const UTXO = { Bitcoin: { api: 'https://blockstream.info/api/', page: 'https://blockstream.info/address/', symbol: 'BTC' }, Litecoin: { api: 'https://litecoinspace.org/api/', page: 'https://litecoinspace.org/address/', symbol: 'LTC' } };
function utxoTxs(ctx, coin, a) {
	if (!ctx.txs) {
		ctx.txs = (async () => {
			const all = [];
			let url = UTXO[coin].api + 'address/' + enc(a) + '/txs';
			for (let page = 0; page < 4; page++) {
				const list = expect(await get(url));
				all.push(...list);
				const confirmed = list.filter((t) => t.status && t.status.confirmed);
				if (confirmed.length < 25) break;
				url = UTXO[coin].api + 'address/' + enc(a) + '/txs/chain/' + enc(confirmed[confirmed.length - 1].txid);
			}
			return all;
		})();
		ctx.txs.catch(() => { ctx.txs = null; });
	}
	return ctx.txs;
}
// In these ledgers one operation has many senders and receivers. For money going out the receivers are counted,
// for money coming in the senders; change returning to the same address is left out.
function utxoFlows(a, txs) {
	const moves = [], history = [];
	for (const t of txs) {
		const ins = (t.vin || []).map((i) => i.prevout).filter(Boolean), outs = t.vout || [];
		const sum = (list) => list.reduce((n, o) => n + BigInt(o.value || 0), 0n);
		const spent = sum(ins.filter((o) => o.scriptpubkey_address === a)), got = sum(outs.filter((o) => o.scriptpubkey_address === a)), net = got - spent;
		const incoming = net > 0n;
		const others = incoming ? ins : outs;
		const peers = new Map();
		for (const o of others) { const p = o.scriptpubkey_address; if (p && p !== a) peers.set(p, (peers.get(p) || 0n) + BigInt(o.value || 0)); }
		for (const [peer, value] of peers) moves.push({ peer, in: incoming, amount: incoming ? (peers.size === 1 ? net : 0n) : value });
		history.push({ time: t.status && t.status.block_time, id: t.txid, net, peers: [...peers.keys()] });
	}
	return { moves, history };
}
async function utxoHistoryRows(ctx, coin, a) {
	const { history } = utxoFlows(a, await utxoTxs(ctx, coin, a));
	return history.slice(0, 80).map((h) => {
		const r = row(h.time ? day(h.time) : 'ждёт подтверждения', (h.net > 0n ? '← получено ' : '→ отправлено ') + units(h.net < 0n ? -h.net : h.net, 8, 8) + ' ' + UTXO[coin].symbol + ' · адресов на другой стороне: ' + h.peers.length, (coin === 'Bitcoin' ? 'https://blockstream.info/tx/' : 'https://litecoinspace.org/tx/') + enc(h.id));
		r.seek = h.id;
		return dress(r, { in: h.net > 0n, amount: units(h.net < 0n ? -h.net : h.net, 8, 8) + ' ' + UTXO[coin].symbol, comment: 'адресов на другой стороне: ' + h.peers.length });
	});
}
async function utxoPeerRows(ctx, coin, a) {
	const { moves } = utxoFlows(a, await utxoTxs(ctx, coin, a));
	const rows = peerRows(moves, 8, UTXO[coin].symbol, (p) => UTXO[coin].page + enc(p));
	if (rows.length) rows.push(row('Как считано', 'суммы входящих указаны только там, где отправитель один: иначе их доли в операции неизвестны'));
	return rows;
}
async function utxoAccountRows(coin, a) {
	const j = expect(await get(UTXO[coin].api + 'address/' + enc(a))), c = j.chain_stats, s = ' ' + UTXO[coin].symbol;
	return [row('Остаток', units(BigInt(c.funded_txo_sum) - BigInt(c.spent_txo_sum), 8, 8) + s), row('Получено всего', units(c.funded_txo_sum, 8, 8) + s), row('Отправлено всего', units(c.spent_txo_sum, 8, 8) + s), row('Операций', c.tx_count)];
}

// ---------------------------------------------------------------- Ethereum (Blockscout)
const ETH_API = 'https://eth.blockscout.com/api/v2/';
const ethLink = (a) => 'https://eth.blockscout.com/address/' + enc(a);
async function ethAccountRows(a) {
	const j = expect(await get(ETH_API + 'addresses/' + enc(a))), rows = [];
	const add = (k, v, l, level) => { if (v) rows.push(row(k, v, l, level)); };
	if (j.is_scam) add('Внимание', 'обозреватель помечает этот адрес как мошеннический', '', 'bad');
	add('Остаток', units(j.coin_balance || 0, 18) + ' ETH'); add('Имя ENS', j.ens_domain_name); add('Метка обозревателя', j.name);
	add('Тип', j.is_contract ? (j.proxy_type === 'eip7702' ? 'кошелёк с делегированным кодом (EIP-7702)' : 'смарт-контракт') : 'обычный адрес');
	for (const t of j.public_tags || []) add('Метка', t.display_name || t.label);
	add('Создатель контракта', j.creator_address_hash, j.creator_address_hash && ethLink(j.creator_address_hash));
	return rows;
}
function ethTxs(ctx, a) {
	if (!ctx.txs) {
		ctx.txs = (async () => {
			const all = [];
			let next = '';
			for (let page = 0; page < 6; page++) {
				const j = expect(await get(ETH_API + 'addresses/' + enc(a) + '/transactions' + next));
				all.push(...(j.items || []));
				if (!j.next_page_params) break;
				next = '?' + Object.entries(j.next_page_params).map(([k, v]) => enc(k) + '=' + enc(v === null ? 'null' : String(v))).join('&');
			}
			return all;
		})();
		ctx.txs.catch(() => { ctx.txs = null; });
	}
	return ctx.txs;
}
function ethMoves(a, txs) {
	const me = a.toLowerCase(), moves = [];
	for (const t of txs) {
		const from = t.from || {}, to = t.to || {}, incoming = String(to.hash || '').toLowerCase() === me, other = incoming ? from : to;
		if (!other.hash || other.hash.toLowerCase() === me) continue;
		moves.push({ time: Math.floor(Date.parse(t.timestamp) / 1000), in: incoming, peer: other.hash, name: other.ens_domain_name || other.name || '', scam: !!other.is_scam, amount: BigInt(t.value || 0), method: t.method || '', id: t.hash });
	}
	return moves;
}
async function ethHistoryRows(ctx, a) {
	return ethMoves(a, await ethTxs(ctx, a)).slice(0, 50).map((m) => { const r = row(m.time ? day(m.time) : 'ждёт', (m.in ? '← ' : '→ ') + units(m.amount, 18) + ' ETH' + (m.in ? ' от ' : ' на ') + (m.name || m.peer) + (m.method ? ' · ' + clip(m.method, 30) : ''), 'https://eth.blockscout.com/tx/' + enc(m.id), m.scam ? 'warn' : undefined); r.seek = m.id; return dress(r, { in: m.in, amount: units(m.amount, 18) + ' ETH', who: m.name || m.peer, comment: clip(m.method, 40) }); });
}
const ethPeerRows = async (ctx, a) => peerRows(ethMoves(a, await ethTxs(ctx, a)), 18, 'ETH', ethLink);
async function ethTokenRows(a) {
	const j = expect(await get(ETH_API + 'addresses/' + enc(a) + '/token-transfers?type=ERC-20'));
	return (j.items || []).slice(0, 50).map((t) => { const token = t.token || {}, incoming = String((t.to || {}).hash || '').toLowerCase() === a.toLowerCase(), other = (incoming ? t.from : t.to) || {}; const r = row(String(t.timestamp || '').slice(0, 16).replace('T', ' '), (incoming ? '← ' : '→ ') + units((t.total && t.total.value) || 0, Number((t.total && t.total.decimals) || token.decimals || 0)) + ' ' + clip(token.symbol, 16) + (incoming ? ' от ' : ' на ') + (other.ens_domain_name || other.name || other.hash), other.hash && ethLink(other.hash)); r.seek = other.hash; return r; });
}

// ---------------------------------------------------------------- Tron and Solana
const tronLink = (a) => 'https://tronscan.org/#/address/' + enc(a);
async function tronAccountRows(a) {
	const d = (expect(await get('https://api.trongrid.io/v1/accounts/' + enc(a))).data || [])[0];
	if (!d) return [];
	const rows = [row('Остаток', units(d.balance || 0, 6) + ' TRX')];
	if (d.create_time) rows.push(row('Создан', day(d.create_time / 1000)));
	if (d.latest_opration_time) rows.push(row('Последняя операция', day(d.latest_opration_time / 1000)));
	const tokens = (d.trc20 || []).length;
	if (tokens) rows.push(row('Токенов TRC-20', tokens));
	return rows;
}
async function tronTransfers(ctx, a) {
	if (!ctx.txs) {
		ctx.txs = (async () => {
			const all = [];
			for (let start = 0; start < 300; start += 50) {
				const list = expect(await get('https://apilist.tronscanapi.com/api/filter/trc20/transfers?relatedAddress=' + enc(a) + '&limit=50&start=' + start)).token_transfers || [];
				all.push(...list);
				if (list.length < 50) break;
			}
			return all;
		})();
		ctx.txs.catch(() => { ctx.txs = null; });
	}
	return ctx.txs;
}
function tronMoves(a, list) {
	return list.map((t) => { const incoming = t.to_address === a, info = t.tokenInfo || {}, tag = incoming ? t.from_address_tag : t.to_address_tag; return { time: Math.floor((t.block_ts || 0) / 1000), in: incoming, peer: incoming ? t.from_address : t.to_address, name: (tag && (tag.from_address_tag || tag.to_address_tag)) || '', amount: BigInt(String(t.quant || 0).split('.')[0]), decimals: Number(info.tokenDecimal === undefined ? 6 : info.tokenDecimal), symbol: clip(info.tokenAbbr || '?', 16), scam: !!t.riskTransaction, id: t.transaction_id, contract: t.contract_address || info.tokenId || '' }; }).filter((m) => m.peer && m.peer !== a);
}
async function tronHistoryRows(ctx, a) {
	return tronMoves(a, await tronTransfers(ctx, a)).map((m) => { const r = row(day(m.time), (m.in ? '← ' : '→ ') + units(m.amount, m.decimals) + ' ' + m.symbol + (m.in ? ' от ' : ' на ') + (m.name || m.peer), 'https://tronscan.org/#/transaction/' + enc(m.id), m.scam ? 'warn' : undefined); r.seek = m.peer; return dress(r, { in: m.in, amount: units(m.amount, m.decimals) + ' ' + m.symbol, who: m.name || m.peer }); });
}
// sums of different tokens must not be added together: the one met most often is counted
async function tronPeerRows(ctx, a) {
	const moves = tronMoves(a, await tronTransfers(ctx, a));
	if (!moves.length) return [];
	const seen = new Map(); for (const m of moves) seen.set(m.symbol, (seen.get(m.symbol) || 0) + 1);
	const main = [...seen].sort((x, y) => y[1] - x[1])[0][0], list = moves.filter((m) => m.symbol === main);
	return [...peerRows(list, list[0].decimals, main, tronLink), row('Как считано', 'последние переводы токенов; здесь только ' + main + ', чтобы не складывать разные монеты')];
}
async function solana(method, params) {
	const r = await requestUrl({ url: 'https://api.mainnet-beta.solana.com', method: 'POST', throw: false, contentType: 'application/json', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
	if (r.status !== 200) throw badAnswer(r.status);
	const j = JSON.parse(r.text);
	if (j.error) throw new Error(clip(j.error.message, 120));
	return j.result;
}
async function solanaRows(a) {
	const [balance, sigs] = [await solana('getBalance', [a]), await solana('getSignaturesForAddress', [a, { limit: 25 }])];
	return [row('Остаток', units(balance.value, 9) + ' SOL'), ...(sigs || []).map((s) => row(s.blockTime ? day(s.blockTime) : '—', s.err ? 'операция с ошибкой' : 'операция', 'https://solscan.io/tx/' + enc(s.signature)))];
}

// ---------------------------------------------------------------- one operation by its hash
async function txRows(hash) {
	if (/^0x/i.test(hash)) {
		const r = await get(ETH_API + 'transactions/' + enc(hash));
		if (r.status === 404) return [];
		const t = expect(r), rows = [row('Сеть', 'Ethereum', 'https://eth.blockscout.com/tx/' + enc(hash)), row('Статус', t.status || '—'), row('Сумма', units(t.value || 0, 18) + ' ETH')];
		if (t.timestamp) rows.push(row('Время', String(t.timestamp).slice(0, 19).replace('T', ' ')));
		for (const [label, side] of [['Отправитель', t.from], ['Получатель', t.to]]) if (side && side.hash) { const x = row(label, side.hash, ethLink(side.hash)); x.seek = side.hash; rows.push(x); }
		if (t.method) rows.push(row('Метод', t.method));
		return rows;
	}
	const rows = [];
	const [btc, ton, tron] = await Promise.all([get('https://blockstream.info/api/tx/' + enc(hash)).catch(() => null), tonGet('events/' + enc(hash)).catch(() => null), get('https://apilist.tronscanapi.com/api/transaction-info?hash=' + enc(hash)).catch(() => null)]);
	if (btc && btc.status === 200 && btc.json) {
		rows.push(row('Сеть', 'Bitcoin', 'https://blockstream.info/tx/' + enc(hash)));
		if (btc.json.status && btc.json.status.block_time) rows.push(row('Время', day(btc.json.status.block_time)));
		for (const [label, list] of [['Откуда', (btc.json.vin || []).map((i) => i.prevout).filter(Boolean)], ['Куда', btc.json.vout || []]]) for (const o of list.slice(0, 30)) if (o.scriptpubkey_address) { const x = row(label, o.scriptpubkey_address + ' · ' + units(o.value, 8, 8) + ' BTC'); x.seek = o.scriptpubkey_address; rows.push(x); }
	}
	if (ton && ton.status === 200 && ton.json) {
		rows.push(row('Сеть', 'TON', 'https://tonviewer.com/transaction/' + enc(hash)), row('Время', day(ton.json.timestamp)));
		for (const act of ton.json.actions || []) { const p = act.simple_preview || {}; rows.push(row(p.name || act.type, clip(p.description, 160))); const b = act[act.type] || {}; for (const [label, side] of [['Отправитель', b.sender], ['Получатель', b.recipient]]) if (side && side.address) { const f = tonFriendly(side.address), x = row(label, (side.name ? side.name + ' · ' : '') + f, tonLink(f)); x.seek = f; rows.push(x); } }
	}
	if (tron && tron.status === 200 && tron.json && tron.json.hash) {
		rows.push(row('Сеть', 'Tron', 'https://tronscan.org/#/transaction/' + enc(hash)));
		if (tron.json.timestamp) rows.push(row('Время', day(tron.json.timestamp / 1000)));
		for (const [label, a] of [['Отправитель', tron.json.ownerAddress], ['Получатель', tron.json.toAddress]]) if (a) { const x = row(label, a, tronLink(a)); x.seek = a; rows.push(x); }
	}
	return rows;
}

// ---------------------------------------------------------------- which wallet checks apply
function walletChecks(coin) {
	const list = walletChecksOf(coin);
	if (!COIN_OF[coin]) return list;
	const read = (id, title, make, draw) => check(id, title, 'по истории переводов', async (v, ctx) => make(await bookOf(ctx, coin, v), v, ctx), draw);
	return [
		read('brief', 'Что нашлось', (b, v, ctx) => briefRows(b, coin, ctx.labels)),
		read('safety', 'Проверка перед переводом', (b, v, ctx) => safetyRows(v, b, coin, ctx.labels, ctx.known)),
		...list,
		read('flow', 'Пришло и ушло дальше', (b, v, ctx) => flowRows(b, coin, ctx.labels)),
		read('hours', 'Часы активности', (b) => hourRows(b, coin)),
	];
}
function walletChecksOf(coin) {
	const mk = (id, title, source, run, draw) => check(id, title, source, run, draw);
	const first = mk('wallet', 'Адрес', 'считается на этом компьютере', async (v) => walletRows(v));
	if (coin === 'TON') return [
		mk('account', 'Кошелёк', 'tonapi.io', (v, ctx) => tonAccountRows(ctx, v), 'stats'),
		mk('nfts', 'Подарки Telegram и NFT', 'tonapi.io', (v, ctx) => tonNftRows(ctx, v), 'gallery'),
		mk('peers', 'С кем были переводы', 'по истории до 600 событий, tonapi.io', (v, ctx) => tonPeerRows(ctx, v), 'peers'),
		mk('history', 'Операции', 'tonapi.io', (v, ctx) => tonHistoryRows(ctx, v), 'timeline'),
		mk('linked', 'Связанные кошельки', 'общие депозитные адреса, tonapi.io', (v, ctx) => tonLinkedRows(ctx, v)),
		mk('tokens', 'Токены', 'tonapi.io', (v, ctx) => tonTokenRows(ctx, v), 'tokens'),
	];
	if (UTXO[coin]) return [first,
		mk('account', 'Остаток и обороты', UTXO[coin].api.split('/')[2], (v) => utxoAccountRows(coin, v), 'stats'),
		mk('peers', 'С кем были переводы', 'по последним операциям, до 100', (v, ctx) => utxoPeerRows(ctx, coin, v), 'peers'),
		mk('history', 'Операции', UTXO[coin].api.split('/')[2], (v, ctx) => utxoHistoryRows(ctx, coin, v), 'timeline'),
	];
	if (coin === 'Ethereum и совместимые сети') return [first,
		mk('account', 'Адрес в Ethereum', 'eth.blockscout.com', (v) => ethAccountRows(v), 'stats'),
		mk('peers', 'С кем были переводы', 'по последним 50 операциям', (v, ctx) => ethPeerRows(ctx, v), 'peers'),
		mk('history', 'Операции', 'eth.blockscout.com', (v, ctx) => ethHistoryRows(ctx, v), 'timeline'),
		mk('tokens', 'Переводы токенов', 'eth.blockscout.com', (v) => ethTokenRows(v)),
	];
	if (coin === 'Tron') return [first,
		mk('account', 'Кошелёк Tron', 'api.trongrid.io', (v) => tronAccountRows(v), 'stats'),
		mk('peers', 'С кем были переводы', 'по последним 50 переводам, tronscan', (v, ctx) => tronPeerRows(ctx, v), 'peers'),
		mk('history', 'Переводы токенов', 'tronscan', (v, ctx) => tronHistoryRows(ctx, v), 'timeline'),
	];
	if (coin === 'Solana') return [first, mk('account', 'Остаток и операции', 'api.mainnet-beta.solana.com', (v) => solanaRows(v))];
	return [first];
}
const allWalletChecks = () => ['TON', 'Bitcoin', 'Ethereum и совместимые сети', 'Tron', 'Solana', 'Litecoin'].map((coin) => [coin, walletChecks(coin)]);
