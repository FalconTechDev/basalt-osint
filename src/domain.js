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

const DISPOSABLE = new Set('10minutemail.com 10minutemail.net 1secmail.com 1secmail.net 1secmail.org 20minutemail.com 33mail.com anonbox.net burnermail.io byom.de discard.email discardmail.com dispostable.com dropmail.me emailondeck.com fakeinbox.com fakemail.net getairmail.com getnada.com grr.la guerrillamail.biz guerrillamail.com guerrillamail.de guerrillamail.net guerrillamail.org inboxkitten.com mail.tm mailcatch.com maildrop.cc mailinator.com mailinator.net mailnesia.com mailsac.com mintemail.com mohmal.com mytemp.email nada.email sharklasers.com spam4.me spambox.us spamgourmet.com temp-mail.io temp-mail.org tempail.com tempinbox.com tempmail.dev tempmail.net tempmailo.com throwawaymail.com tmpmail.net tmpmail.org trash-mail.com trashmail.com trashmail.de trashmail.net wegwerfmail.de yopmail.com yopmail.fr yopmail.net'.split(' '));
function isDisposable(domain) {
	const parts = domain.split('.');
	return parts.some((_, i) => i < parts.length - 1 && DISPOSABLE.has(parts.slice(i).join('.')));
}
const disposableRow = (domain) => (isDisposable(domain) ? row('Одноразовая почта', 'домен из списка одноразовых сервисов', '', 'warn') : row('Одноразовая почта', 'в коротком встроенном списке (' + DISPOSABLE.size + ' доменов) не найден'));
