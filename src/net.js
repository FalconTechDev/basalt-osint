// ---------------------------------------------------------------- public services
// the user's own keys, filled from the settings; each one goes only to the service that issued it
const KEYS = {};
const KEY_HEADERS = { 'api.github.com': ['github', (k) => ({ Authorization: 'Bearer ' + k })], 'tonapi.io': ['tonapi', (k) => ({ Authorization: 'Bearer ' + k })], 'urlscan.io': ['urlscan', (k) => ({ 'API-Key': k })] };
function keyFor(url) {
	let host = ''; try { const u = new URL(url); if (u.protocol === 'https:') host = u.hostname; } catch (e) { return {}; }
	const rule = KEY_HEADERS[host];
	return rule && KEYS[rule[0]] ? rule[1](KEYS[rule[0]]) : {};
}
// while a case is being collected every answer is kept as it came
let RAW = null;
async function get(url, headers) {
	let timer;
	const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('нет ответа за 25 секунд')), 25000); });
	try {
		const r = await Promise.race([requestUrl({ url, throw: false, headers: Object.assign({ Accept: 'application/json', 'User-Agent': 'Basalt-OSINT' }, keyFor(url), headers) }), late]);
		const text = String(r.text || '');
		if (RAW) RAW.push({ url, at: new Date().toISOString(), status: r.status, text });
		let json = null; try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
		return { status: r.status, json, text };
	} finally { clearTimeout(timer); }
}
const badAnswer = (status) => new Error(status === 429 ? 'слишком много запросов, повторите позже' : 'ответ ' + status);
function expect(r) {
	if (r.status !== 200 || r.json === null) throw badAnswer(r.status);
	return r.json;
}

const DNS_CODE = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };
async function dnsAsk(name, type) {
	const j = expect(await get('https://dns.google/resolve?name=' + enc(name) + '&type=' + type));
	if (j.Status !== 0 && j.Status !== 3) throw new Error('DNS-ошибка ' + j.Status);
	return { signed: !!j.AD, exists: j.Status === 0, records: (j.Answer || []).filter((a) => a.type === DNS_CODE[type]).map((a) => String(a.data)) };
}
const dns = async (name, type) => (await dnsAsk(name, type)).records;
// long TXT records come in quoted pieces
const unquote = (s) => (s.startsWith('"') ? s.replace(/^"|"$/g, '').replace(/"\s+"/g, '') : s);
const txt = async (name) => (await dns(name, 'TXT')).map(unquote);

// ---------------------------------------------------------------- direct requests to a site
// Node's own network, so that redirects, headers and the certificate are seen as they are. A name that leads into the
// home or office network is refused: a made-up domain must not make this computer knock on its own router.
const node = (name) => window.require(name);
function guardedLookup(host, options, callback) {
	node('dns').lookup(host, Object.assign({}, options, { all: true }), (err, list) => {
		if (err) return callback(err);
		const open = list.filter((a) => !isLocalIp(a.address));
		if (!open.length) return callback(new Error('адрес ведёт в локальную сеть, запрос не отправлен'));
		if (options && options.all) return callback(null, open);
		return callback(null, open[0].address, open[0].family);
	});
}

function certRows(cert, authorized, reason, protocol) {
	if (!cert || !cert.subject) return [];
	const days = Math.floor((new Date(cert.valid_to) - Date.now()) / 864e5);
	const names = String(cert.subjectaltname || '').split(',').map((x) => x.trim().replace(/^DNS:/, '')).filter(Boolean);
	return [
		row('Проверка', authorized ? 'сертификат доверенный' : 'не прошла: ' + reason, '', authorized ? 'ok' : 'bad'),
		row('Кому выдан', cert.subject.CN || names[0] || '—'),
		row('Кем выдан', [cert.issuer && cert.issuer.O, cert.issuer && cert.issuer.CN].filter(Boolean).join(', ') || '—'),
		row('Действует до', new Date(cert.valid_to).toISOString().slice(0, 10) + ' (дней: ' + days + ')', '', days < 0 ? 'bad' : days < 15 ? 'warn' : 'ok'),
		row('Версия TLS', protocol || '—', '', /TLSv1(\.1)?$/.test(protocol || '') ? 'warn' : undefined),
		...names.slice(0, 30).map((n) => row('Имя в сертификате', n)),
	];
}

// one request, no redirects followed; at most `limit` bytes of the body are read and the rest is never downloaded
function fetchRaw(url, { method = 'GET', headers = {}, limit = 262144, timeout = 12000 } = {}) {
	return new Promise((resolve, reject) => {
		const u = new URL(url);
		if (u.protocol !== 'https:' && u.protocol !== 'http:') return reject(new Error('такой адрес не поддерживается'));
		const literal = u.hostname.replace(/^\[|\]$/g, '');
		if ((/^[\d.]+$/.test(literal) || literal.includes(':')) && isLocalIp(literal)) return reject(new Error('адрес ведёт в локальную сеть, запрос не отправлен'));
		const lib = node(u.protocol === 'https:' ? 'https' : 'http');
		let done = false, timer = null;
		const finish = (fn, v) => { if (done) return; done = true; clearTimeout(timer); fn(v); };
		const req = lib.request(u, { method, lookup: guardedLookup, agent: false, rejectUnauthorized: false, headers: Object.assign({ 'User-Agent': 'Basalt-OSINT', Accept: '*/*', 'Accept-Encoding': 'identity' }, headers) }, (res) => {
			const s = res.socket, tls = s && typeof s.getPeerCertificate === 'function' ? { cert: s.getPeerCertificate(), authorized: s.authorized, reason: String(s.authorizationError || ''), protocol: s.getProtocol && s.getProtocol() } : null;
			const parts = []; let size = 0;
			const out = () => { finish(resolve, { status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).subarray(0, limit).toString('utf8'), tls, url }); req.destroy(); };
			if (method === 'HEAD' || !limit) return out();
			res.on('data', (c) => { parts.push(c); size += c.length; if (size >= limit) out(); });
			res.on('end', out);
			res.on('error', (e) => finish(reject, e));
		});
		timer = setTimeout(() => { finish(reject, new Error('сайт не ответил за ' + Math.round(timeout / 1000) + ' секунд')); req.destroy(); }, timeout);
		req.on('error', (e) => finish(reject, e));
		req.end();
	});
}

// the same, following up to six redirects and remembering the way
async function follow(url, opts) {
	const chain = [];
	let at = url;
	for (let i = 0; i < 6; i++) {
		const r = await fetchRaw(at, opts);
		chain.push({ url: at, status: r.status });
		if (r.status >= 300 && r.status < 400 && r.headers.location) { at = new URL(r.headers.location, at).toString(); continue; }
		return Object.assign(r, { chain });
	}
	throw new Error('слишком много перенаправлений');
}

async function pool(items, width, job) {
	const out = new Array(items.length);
	let next = 0;
	await Promise.all(Array.from({ length: Math.min(width, items.length) }, async () => {
		while (next < items.length) { const i = next++; out[i] = await job(items[i], i); }
	}));
	return out;
}
