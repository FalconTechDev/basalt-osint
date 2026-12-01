// ---------------------------------------------------------------- domains: public registries only, the site itself is not touched
async function dnsRows(domain) {
	const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SOA'];
	const got = await Promise.all(types.map((t) => dns(domain, t)));
	return types.flatMap((t, i) => got[i].map((v) => row(t, t === 'TXT' ? unquote(v) : v)));
}

// what stands between the domain and somebody sending mail in its name
function mailVerdict(spfRecords, dmarcRecords) {
	const out = [];
	const spf = spfRecords.filter((r) => /^v=spf1(\s|$)/i.test(r));
	if (!spf.length) out.push(row('SPF', 'записи нет: отправителя писем не проверить', '', 'bad'));
	else if (spf.length > 1) out.push(row('SPF', 'записей несколько, такая настройка считается ошибкой', '', 'bad'));
	else out.push(row('SPF', spf[0], '', /\s-all\b/.test(spf[0]) ? 'ok' : /\s\+all\b|\s\?all\b/.test(spf[0]) ? 'bad' : 'warn'));
	const d = dmarcRecords.find((r) => /^v=DMARC1/i.test(r));
	if (!d) out.push(row('DMARC', 'записи нет: письма от имени домена легче подделать', '', 'bad'));
	else {
		const p = (/;\s*p\s*=\s*(\w+)/i.exec(d) || [])[1];
		out.push(row('DMARC', d, '', /reject|quarantine/i.test(p || '') ? 'ok' : 'warn'));
	}
	return out;
}
const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'k2', 'mail', 'dkim', 's1', 's2'];
async function mailRows(domain) {
	const [own, dmarc, sts, rpt] = await Promise.all([txt(domain), txt('_dmarc.' + domain), txt('_mta-sts.' + domain), txt('_smtp._tls.' + domain)]);
	const out = mailVerdict(own, dmarc);
	const keys = await Promise.all(DKIM_SELECTORS.map(async (s) => ((await txt(s + '._domainkey.' + domain)).some((r) => /(^|;)\s*p=[A-Za-z0-9+/]/.test(r)) ? s : null)));
	const found = keys.filter(Boolean);
	out.push(row('DKIM', found.length ? 'найдены селекторы: ' + found.join(', ') : 'среди ' + DKIM_SELECTORS.length + ' частых селекторов не найден (могут быть другие)', '', found.length ? 'ok' : undefined));
	out.push(row('MTA-STS', sts.find((r) => /^v=STSv1/i.test(r)) || 'не объявлен'));
	out.push(row('TLS-RPT', rpt.find((r) => /^v=TLSRPTv1/i.test(r)) || 'не объявлен'));
	return out;
}
async function dnssecRows(domain) {
	const [a, ds, caa] = await Promise.all([dnsAsk(domain, 'A'), dns(domain, 'DS'), dns(domain, 'CAA')]);
	return [
		row('DNSSEC', a.signed ? 'ответы подписаны и проверены' : ds.length ? 'запись DS есть, но подпись не подтверждена' : 'не включён', '', a.signed ? 'ok' : 'warn'),
		row('CAA', caa.length ? 'выпуск сертификатов ограничен' : 'не задан: сертификат может выпустить любой центр', '', caa.length ? 'ok' : 'warn'),
	];
}

const vcardName = (e) => { const f = e && e.vcardArray && e.vcardArray[1] && e.vcardArray[1].find((x) => x[0] === 'fn'); return f ? String(f[3]) : ''; };
function rdapRows(j) {
	const rows = [];
	const add = (k, v) => { if (v) rows.push(row(k, v)); };
	add('Имя', j.ldhName || j.name);
	add('Диапазон', j.startAddress && j.startAddress + ' – ' + j.endAddress);
	add('Страна', j.country);
	for (const e of j.entities || []) if ((e.roles || []).some((r) => r === 'registrar' || r === 'registrant')) add((e.roles || []).includes('registrar') ? 'Регистратор' : 'Владелец', vcardName(e) || e.handle);
	const NAMES = { registration: 'Зарегистрирован', expiration: 'Оплачен до', 'last changed': 'Изменён' };
	for (const ev of j.events || []) if (NAMES[ev.eventAction]) add(NAMES[ev.eventAction], String(ev.eventDate).slice(0, 10));
	add('Статус', (j.status || []).join(', '));
	add('NS', (j.nameservers || []).map((n) => n.ldhName).filter(Boolean).join(', '));
	return rows;
}
async function rdap(kind, value) {
	const r = await get('https://rdap.org/' + kind + '/' + enc(value));
	if (r.status === 404) throw new Error('в реестре RDAP записи нет (не все зоны его поддерживают)');
	return rdapRows(expect(r));
}

// only names that really sit under the domain
function under(names, domain) {
	const out = new Set();
	for (const n of names) {
		const h = String(n || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
		if (h !== domain && h.endsWith('.' + domain) && /^[a-z0-9_.-]+$/.test(h)) out.add(h);
	}
	return [...out];
}
const subdomains = (crt, domain) => under(crt.flatMap((c) => String(c.name_value || '').split('\n')), domain).sort();
const SUB_SOURCES = [
	['crt.sh', async (d) => subdomains(expect(await get('https://crt.sh/?q=' + enc('%.' + d) + '&output=json')), d)],
	['CertSpotter', async (d) => under(expect(await get('https://api.certspotter.com/v1/issuances?domain=' + enc(d) + '&include_subdomains=true&expand=dns_names')).flatMap((c) => c.dns_names || []), d)],
	['HackerTarget', async (d) => { const r = await get('https://api.hackertarget.com/hostsearch/?q=' + enc(d)); if (r.status !== 200 || /API count exceeded|^error/i.test(r.text)) throw badAnswer(r.status === 200 ? 429 : r.status); return under(r.text.split('\n').map((l) => l.split(',')[0]), d); }],
];
// three sources are asked together; the list stands as long as one of them answered, and says which did not
async function allSubdomains(domain) {
	const got = await Promise.all(SUB_SOURCES.map(async ([n, f]) => { try { return { n, list: await f(domain) }; } catch (e) { return { n, error: e.message }; } }));
	if (got.every((g) => g.error)) throw new Error(got.map((g) => g.n + ': ' + g.error).join('; '));
	const names = [...new Set(got.flatMap((g) => g.list || []))].sort();
	return { names, silent: got.filter((g) => g.error).map((g) => g.n + ' (' + g.error + ')') };
}
async function subdomainRows(domain) {
	const { names, silent } = await allSubdomains(domain);
	const rows = names.slice(0, 500).map((h) => row('Имя', h));
	if (names.length > 500) rows.push(row('Ещё', names.length - 500));
	if (silent.length) rows.push(row('Не ответили', silent.join('; '), '', 'warn'));
	return rows;
}

// DNS brute-force: common subdomain names checked against real DNS records
const DNS_BRUTE_NAMES = [
	'www', 'mail', 'smtp', 'pop', 'pop3', 'imap', 'webmail', 'mx', 'mx1', 'mx2',
	'ftp', 'sftp', 'ssh', 'vpn', 'remote', 'gateway', 'proxy', 'ns', 'ns1', 'ns2',
	'api', 'api2', 'api3', 'dev', 'test', 'staging', 'uat', 'qa', 'demo', 'preview',
	'beta', 'alpha', 'lab', 'old', 'new', 'v2', 'app', 'apps', 'mobile', 'static',
	'cdn', 'media', 'img', 'images', 'assets', 'files', 'uploads', 'download',
	'admin', 'cpanel', 'whm', 'plesk', 'wp', 'blog', 'forum', 'shop', 'store',
	'help', 'support', 'docs', 'wiki', 'status', 'monitor', 'grafana', 'kibana',
	'git', 'gitlab', 'jenkins', 'ci', 'registry', 'docker', 'k8s', 'cloud',
	'db', 'database', 'mysql', 'postgres', 'redis', 'elastic', 'search',
	'm', 'secure', 'login', 'auth', 'sso', 'id', 'connect',
];
async function dnsBruteRows(domain) {
	const found = await pool(DNS_BRUTE_NAMES, 12, async (sub) => {
		const full = sub + '.' + domain;
		try {
			const ips = await dns(full, 'A');
			if (ips.length) return row(full, ips[0] + (ips.length > 1 ? ' ещё +' + (ips.length - 1) : ''), 'https://' + full + '/');
			const cname = await dns(full, 'CNAME');
			if (cname.length) return row(full, '→ ' + cname[0].replace(/\.$/, ''), 'https://' + full + '/');
		} catch (e) { /* not found */ }
		return null;
	});
	const rows = found.filter(Boolean);
	if (!rows.length) return [row('DNS-перебор', 'из ' + DNS_BRUTE_NAMES.length + ' частых имён ничего не найдено', '', 'ok')];
	rows.unshift(row('Найдено поддоменов', String(rows.length) + ' из ' + DNS_BRUTE_NAMES.length + ' частых имён'));
	return rows;
}

async function waybackRows(domain) {
	const j = expect(await get('https://archive.org/wayback/available?url=' + enc(domain)));
	const s = j.archived_snapshots && j.archived_snapshots.closest;
	const rows = [];
	if (s) rows.push(row('Последняя копия', String(s.timestamp).replace(/^(\d{4})(\d\d)(\d\d).*/, '$1-$2-$3'), String(s.url).replace(/^http:/, 'https:').replace(/[<>\s]/g, '')));
	rows.push(row('Все копии', 'календарь архива', 'https://web.archive.org/web/*/' + enc(domain)));
	return rows;
}

async function urlscanRows(domain) {
	const j = expect(await get('https://urlscan.io/api/v1/search/?q=' + enc('page.domain:' + domain) + '&size=10'));
	return (j.results || []).map((x) => row(String((x.task && x.task.time) || '').slice(0, 10), (x.page && [x.page.url, x.page.ip, x.page.server].filter(Boolean).join(' · ')) || '—', 'https://urlscan.io/result/' + String((x.task && x.task.uuid) || x._id).replace(/[^\w-]/g, '') + '/'));
}

async function urlhausRows(domain, key) {
	const r = await requestUrl({ url: 'https://urlhaus-api.abuse.ch/v1/host/', method: 'POST', throw: false, headers: { 'Auth-Key': key }, contentType: 'application/x-www-form-urlencoded', body: 'host=' + enc(domain) });
	if (r.status === 401 || r.status === 403) throw new Error('ключ URLhaus не принят');
	if (r.status !== 200) throw badAnswer(r.status);
	const j = JSON.parse(r.text);
	if (j.query_status === 'no_results') return [row('URLhaus', 'в базе вредоносных адресов не значится', '', 'ok')];
	return [row('URLhaus', 'в базе есть вредоносные адреса: ' + (j.url_count || (j.urls || []).length), String(j.urlhaus_reference || '').replace(/[<>\s]/g, ''), 'bad'), ...(j.urls || []).slice(0, 20).map((u) => row(u.url_status || 'адрес', u.url, '', 'warn'))];
}

// the addresses the name points to, and what Shodan's free index already knows about them
async function hostRows(domain) {
	const ips = (await dns(domain, 'A')).filter((ip) => !isLocalIp(ip)).slice(0, 4);
	const rows = [];
	for (const ip of ips) {
		rows.push(row('Адрес', ip));
		for (const r of await internetDbRows(ip)) rows.push(r);
	}
	return rows;
}

// where else the world knows this domain: its place among the most visited and the browsers' built-in HTTPS list
async function standingRows(domain) {
	const [rank, hsts] = await Promise.all([get('https://tranco-list.eu/api/ranks/domain/' + enc(domain)).catch(() => null), get('https://hstspreload.org/api/v2/status?domain=' + enc(domain)).catch(() => null)]);
	const rows = [];
	const place = rank && rank.json && rank.json.ranks && rank.json.ranks[0];
	rows.push(row('Рейтинг Tranco', place ? 'место ' + place.rank + ' (' + place.date + ')' : rank && rank.status === 200 ? 'в миллион самых посещаемых не входит' : 'не получено'));
	rows.push(row('HSTS preload', hsts && hsts.json ? (hsts.json.status === 'preloaded' ? 'в списке браузеров: только HTTPS' : 'не в списке: ' + hsts.json.status) : 'не получено', 'https://hstspreload.org/?domain=' + enc(domain)));
	return rows;
}

// TXT records give away which services the owner has connected
const SERVICES = [[/^google-site-verification=/i, 'Google (Search Console / Workspace)'], [/^yandex-verification:/i, 'Яндекс Вебмастер'], [/^MS=ms/i, 'Microsoft 365'], [/^facebook-domain-verification=/i, 'Meta Business'], [/^apple-domain-verification=/i, 'Apple'], [/^atlassian-domain-verification=/i, 'Atlassian'], [/^docusign=/i, 'DocuSign'], [/^adobe-idp-site-verification=|^adobe-sign-verification=/i, 'Adobe'], [/^stripe-verification=/i, 'Stripe'], [/^zoom[-_]?(domain[-_])?verification|^ZOOM_verify/i, 'Zoom'], [/^slack-domain-verification=/i, 'Slack'], [/^notion[-_]domain[-_]verification/i, 'Notion'], [/^openai-domain-verification=/i, 'OpenAI'], [/^anthropic-domain-verification/i, 'Anthropic'], [/^github-|^_github/i, 'GitHub'], [/^mailru-(domain|verification):?/i, 'Mail.ru'], [/include:_spf\.google\.com/i, 'почта Google'], [/include:spf\.protection\.outlook\.com/i, 'почта Microsoft'], [/include:_spf\.yandex\.net/i, 'почта Яндекса'], [/include:.*sendgrid\.net/i, 'SendGrid'], [/include:.*mailgun\.org/i, 'Mailgun'], [/include:.*mcsv\.net/i, 'Mailchimp'], [/include:.*amazonses\.com/i, 'Amazon SES'], [/include:.*zendesk\.com/i, 'Zendesk']];
function servicesIn(records) {
	const out = new Map();
	for (const r of records) for (const [re, name] of SERVICES) if (re.test(r) && !out.has(name)) out.set(name, row('Сервис', name));
	return [...out.values()];
}
const serviceRows = async (domain) => servicesIn(await txt(domain));

async function neighbourRows(ip) {
	const r = await get('https://api.hackertarget.com/reverseiplookup/?q=' + enc(ip));
	if (r.status !== 200 || /API count exceeded|^error/i.test(r.text)) throw badAnswer(r.status === 200 ? 429 : r.status);
	if (/no (dns )?(a )?records? found/i.test(r.text)) return [];
	const names = [...new Set(r.text.split('\n').map((x) => x.trim().toLowerCase()).filter((x) => /^[a-z0-9_.-]+\.[a-z0-9-]+$/.test(x)))];
	const rows = names.slice(0, 300).map((n) => row('Имя', n));
	if (names.length > 300) rows.push(row('Ещё', names.length - 300));
	return rows;
}
async function domainNeighbourRows(domain) {
	const ip = (await dns(domain, 'A')).find((x) => !isLocalIp(x));
	if (!ip) return [];
	return (await neighbourRows(ip)).filter((r) => r[1] !== domain);
}

// names that a stranger could pass off as this one: a typo, a missing or doubled letter, a similar sign, another zone
function lookalikes(domain) {
	const parts = domain.split('.'), zone = parts.slice(1).join('.'), name = parts[0], out = new Set();
	const add = (n, z = zone) => { if (n && /^[a-z0-9-]+$/.test(n) && !/^-|-$/.test(n)) out.add(n + '.' + z); };
	for (const z of ['com', 'net', 'org', 'ru', 'info', 'online', 'site', 'xyz', 'top', 'app', 'io', 'co', 'shop']) add(name, z);
	for (let i = 0; i < name.length; i++) {
		add(name.slice(0, i) + name.slice(i + 1));
		add(name.slice(0, i) + name[i] + name.slice(i));
		if (i < name.length - 1) add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2));
		const like = { o: '0', 0: 'o', l: '1', 1: 'l', i: '1', e: '3', a: '4', s: '5', m: 'rn', w: 'vv' }[name[i]];
		if (like) add(name.slice(0, i) + like + name.slice(i + 1));
	}
	for (const w of ['login', 'secure', 'support', 'pay']) { add(name + '-' + w); add(w + '-' + name); }
	out.delete(domain);
	return [...out].slice(0, 90);
}
async function lookalikeRows(domain) {
	const list = lookalikes(domain);
	let failed = 0;
	const found = await pool(list, 8, async (name) => { try { const ips = await dns(name, 'A'); return ips.length ? row(name, 'зарегистрирован и отвечает: ' + ips.slice(0, 2).join(', ')) : null; } catch (e) { failed++; return null; } });
	const rows = found.filter(Boolean);
	rows.push(row('Проверено', list.length + ' похожих имён' + (failed ? ', без ответа: ' + failed : '') + '. Занятое имя ещё не значит, что оно чужое или вредное'));
	return rows;
}

async function routingRows(ip) {
	const ask = async (call, resource) => (await get('https://stat.ripe.net/data/' + call + '/data.json?resource=' + enc(resource))).json;
	const [net, abuse] = await Promise.all([ask('network-info', ip), ask('abuse-contact-finder', ip)]);
	const rows = [], d = (net && net.data) || {};
	if (d.prefix) rows.push(row('Префикс', d.prefix));
	for (const asn of (d.asns || []).slice(0, 3)) {
		const o = await ask('as-overview', 'AS' + asn);
		rows.push(row('Автономная система', 'AS' + asn + (o && o.data && o.data.holder ? ' · ' + o.data.holder : ''), 'https://bgp.he.net/AS' + Number(asn)));
	}
	for (const mail of ((abuse && abuse.data && abuse.data.abuse_contacts) || []).slice(0, 4)) rows.push(row('Куда жаловаться', mail));
	return rows;
}

const DISPOSABLE = new Set('10minutemail.com 10minutemail.net 1secmail.com 1secmail.net 1secmail.org 20minutemail.com 33mail.com anonbox.net burnermail.io byom.de discard.email discardmail.com dispostable.com dropmail.me emailondeck.com fakeinbox.com fakemail.net getairmail.com getnada.com grr.la guerrillamail.biz guerrillamail.com guerrillamail.de guerrillamail.net guerrillamail.org inboxkitten.com mail.tm mailcatch.com maildrop.cc mailinator.com mailinator.net mailnesia.com mailsac.com mintemail.com mohmal.com mytemp.email nada.email sharklasers.com spam4.me spambox.us spamgourmet.com temp-mail.io temp-mail.org tempail.com tempinbox.com tempmail.dev tempmail.net tempmailo.com throwawaymail.com tmpmail.net tmpmail.org trash-mail.com trashmail.com trashmail.de trashmail.net wegwerfmail.de yopmail.com yopmail.fr yopmail.net'.split(' '));
function isDisposable(domain) {
	const parts = domain.split('.');
	return parts.some((_, i) => i < parts.length - 1 && DISPOSABLE.has(parts.slice(i).join('.')));
}
const disposableRow = (domain) => (isDisposable(domain) ? row('Одноразовая почта', 'домен из списка одноразовых сервисов', '', 'warn') : row('Одноразовая почта', 'в коротком встроенном списке (' + DISPOSABLE.size + ' доменов) не найден'));
