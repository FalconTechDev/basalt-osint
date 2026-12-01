// ---------------------------------------------------------------- the site itself: an ordinary visit, on a button
const header = (r, name) => { const v = r.headers[name]; return Array.isArray(v) ? v.join(', ') : v || ''; };
const pageTitle = (html) => ((/<title[^>]*>([\s\S]{0,300}?)<\/title>/i.exec(html) || [])[1] || '').replace(/\s+/g, ' ').trim();

// one front page is enough for both the "answer" and the "protection" cards
function frontPage(ctx, domain) {
	if (!ctx.front) { ctx.front = follow('https://' + domain + '/', { limit: 524288 }); ctx.front.catch(() => { ctx.front = null; }); }
	return ctx.front;
}

const TECH = [
	['WordPress', /wp-content\/|wp-includes\//i], ['1C-Битрикс', /\/bitrix\/(js|templates)\//i], ['Tilda', /tildacdn\.|data-tilda/i], ['Joomla', /content="Joomla/i], ['Drupal', /Drupal\.settings|sites\/default\/files/i],
	['Shopify', /cdn\.shopify\.com/i], ['Wix', /static\.wixstatic\.com/i], ['Next.js', /\/_next\/static\//i], ['Nuxt', /\/_nuxt\//i], ['React', /data-reactroot|react(-dom)?(\.production)?(\.min)?\.js/i], ['Vue', /data-v-[0-9a-f]{8}|vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js/i],
	['Angular', /ng-version=|angular[\\/]core/i], ['Svelte', /svelte\/internal|__svelte/i], ['Ember.js', /ember[-.\d]*(\.min)?\.js/i], ['Laravel', /laravel_session|laravel_token/i], ['Django', /csrfmiddlewaretoken|djdt-|__debug__/i], ['Ruby on Rails', /rails\/ujs|action_cable|data-remote="true"/i],
	['FastAPI', /fastapi|redoc\//i], ['ASP.NET', /aspnetcore|__viewstate|asp\.net_sessionid/i], ['Ghost', /ghost\.io|@tryghost/i],
	['jQuery', /jquery[-.\d]*(\.min)?\.js/i], ['Bootstrap', /bootstrap[-.\d]*(\.min)?\.(js|css)/i], ['Tailwind CSS', /tailwind(\.min)?\.css|tw-/i],
	['Google Analytics', /googletagmanager\.com|google-analytics\.com/i], ['Яндекс Метрика', /mc\.yandex\.ru\/metrika/i], ['Cloudflare Turnstile', /challenges\.cloudflare\.com/i], ['reCAPTCHA', /google\.com\/recaptcha/i], ['hCaptcha', /hcaptcha\.com\/1\/api\.js/i],
];
async function answerRows(ctx, domain) {
	const r = await frontPage(ctx, domain);
	const rows = r.chain.map((c, i) => row(i ? 'Переход' : 'Запрос', c.status + ' ' + c.url));
	const title = pageTitle(r.body);
	if (title) rows.push(row('Заголовок', title));
	for (const [label, name] of [['Сервер', 'server'], ['Движок', 'x-powered-by'], ['Тип', 'content-type'], ['Через', 'via']]) if (header(r, name)) rows.push(row(label, header(r, name)));
	const hay = r.body + '\n' + header(r, 'set-cookie');
	for (const [name, re] of TECH) if (re.test(hay)) rows.push(row('Технология', name));
	if (header(r, 'cf-ray')) rows.push(row('Технология', 'Cloudflare'));
	try {
		const plain = await follow('http://' + domain + '/', { limit: 0 });
		const secure = new URL(plain.chain[plain.chain.length - 1].url).protocol === 'https:';
		rows.push(row('HTTP → HTTPS', secure ? 'перенаправляет на защищённый адрес' : 'страница открывается без шифрования', '', secure ? 'ok' : 'bad'));
	} catch (e) { rows.push(row('HTTP → HTTPS', 'по HTTP не отвечает')); }
	return rows;
}

// judged from the headers of one answer
function protection(headers, secure) {
	const h = (n) => { const v = headers[n]; return Array.isArray(v) ? v.join(', ') : v || ''; };
	const csp = h('content-security-policy'), out = [];
	const need = (name, value, level, missing) => out.push(value ? row(name, value, '', 'ok') : row(name, missing, '', level));
	if (secure) {
		const hsts = h('strict-transport-security'), age = +((/max-age\s*=\s*"?(\d+)/i.exec(hsts) || [])[1] || 0);
		out.push(!hsts ? row('HSTS', 'нет: браузер можно увести на незашифрованный адрес', '', 'warn') : row('HSTS', hsts, '', age >= 15552000 ? 'ok' : 'warn'));
	}
	out.push(!csp ? row('Content-Security-Policy', 'нет', '', 'warn') : row('Content-Security-Policy', csp, '', /script-src[^;]*'unsafe-(inline|eval)'/i.test(csp) && !/nonce-|sha256-/i.test(csp) ? 'warn' : 'ok'));
	need('Защита от вставки во фрейм', h('x-frame-options') || (/frame-ancestors/i.test(csp) ? 'frame-ancestors в CSP' : ''), 'warn', 'нет');
	need('X-Content-Type-Options', h('x-content-type-options'), 'warn', 'нет');
	need('Referrer-Policy', h('referrer-policy'), undefined, 'не задан');
	need('Permissions-Policy', h('permissions-policy'), undefined, 'не задан');
	const cookies = [].concat(headers['set-cookie'] || []);
	for (const c of cookies.slice(0, 20)) {
		const name = c.split('=')[0].trim(), missing = [['Secure', /;\s*secure\b/i], ['HttpOnly', /;\s*httponly\b/i], ['SameSite', /;\s*samesite=/i]].filter(([, re]) => !re.test(c)).map(([n]) => n);
		out.push(row('Cookie ' + name, missing.length ? 'без ' + missing.join(', ') : 'все три флага на месте', '', missing.length ? 'warn' : 'ok'));
	}
	if (/\/\d/.test(h('server'))) out.push(row('Версия сервера', 'видна всем: ' + h('server'), '', 'warn'));
	return out;
}
async function protectionRows(ctx, domain) {
	const r = await frontPage(ctx, domain), rows = protection(r.headers, true);
	const good = rows.filter((x) => x[3] === 'ok').length, judged = rows.filter((x) => x[3]).length;
	return [row('Итог', good + ' из ' + judged + ' проверок пройдено', '', good === judged ? 'ok' : good * 2 >= judged ? 'warn' : 'bad'), ...rows];
}

async function tlsRows(ctx, domain) {
	const r = await fetchRaw('https://' + domain + '/', { method: 'HEAD' });
	return r.tls ? certRows(r.tls.cert, r.tls.authorized, r.tls.reason, r.tls.protocol) : [];
}

async function publicFileRows(ctx, domain) {
	const rows = [];
	const read = async (path, limit) => { try { const r = await follow('https://' + domain + path, { limit }); return r.status === 200 && !/text\/html/i.test(header(r, 'content-type')) ? r.body : null; } catch (e) { return null; } };
	const [wellKnown, root, robots, sitemap, humans] = await Promise.all([read('/.well-known/security.txt', 16384), read('/security.txt', 16384), read('/robots.txt', 65536), read('/sitemap.xml', 131072), read('/humans.txt', 4096)]);
	await frontPage(ctx, domain);
	const sec = wellKnown || root;
	if (sec && /^\s*contact\s*:/im.test(sec)) {
		rows.push(row('security.txt', wellKnown ? 'есть в .well-known' : 'есть в корне сайта', 'https://' + domain + (wellKnown ? '/.well-known/security.txt' : '/security.txt'), 'ok'));
		for (const line of sec.split('\n')) { const m = /^\s*(contact|expires|policy|encryption|preferred-languages)\s*:\s*(.+)$/i.exec(line); if (m) rows.push(row(m[1], m[2].trim())); }
	} else rows.push(row('security.txt', 'нет: непонятно, куда сообщать об уязвимости'));
	if (robots) {
		rows.push(row('robots.txt', 'есть', 'https://' + domain + '/robots.txt'));
		const hidden = [...new Set([...robots.matchAll(/^\s*disallow\s*:\s*(\S+)/gim)].map((m) => m[1]))];
		for (const p of hidden.slice(0, 30)) rows.push(row('Закрыт от поиска', p));
		for (const m of [...robots.matchAll(/^\s*sitemap\s*:\s*(\S+)/gim)].slice(0, 5)) rows.push(row('Карта сайта', m[1]));
	} else rows.push(row('robots.txt', 'нет'));
	if (sitemap && /<(urlset|sitemapindex)/i.test(sitemap)) rows.push(row('sitemap.xml', 'адресов в начале файла: ' + (sitemap.match(/<loc>/gi) || []).length, 'https://' + domain + '/sitemap.xml'));
	if (humans) rows.push(row('humans.txt', 'есть', 'https://' + domain + '/humans.txt'));
	return rows;
}

// ---------------------------------------------------------------- WAF / CDN detection (from public response signals only)
const WAF_SIGNS = [
	['Cloudflare', (h, _b) => !!(h['cf-ray'] || h['cf-cache-status'] || (h['server'] || '').toLowerCase() === 'cloudflare')],
	['Akamai', (h, _b) => !!(h['x-akamai-transformed'] || h['akamai-grn'] || /akamai/i.test(h['server'] || '') || /akamai/i.test(h['via'] || ''))],
	['Imperva / Incapsula', (h, _b) => !!(h['x-incap-ses-0'] || h['x-iinfo'] || /incap_ses|visid_incap/i.test(JSON.stringify(h['set-cookie'] || '')))],
	['Sucuri', (h, _b) => !!(h['x-sucuri-id'] || h['x-sucuri-cache'])],
	['AWS CloudFront', (h, _b) => !!(h['x-amz-cf-id'] || /cloudfront/i.test(h['server'] || '') || /cloudfront/i.test(h['via'] || ''))],
	['F5 BIG-IP', (h, _b) => !!(/bigipserver|BIG-IP/i.test(JSON.stringify(h['set-cookie'] || '')) || /BIG-IP/i.test(h['server'] || ''))],
	['Barracuda', (h, _b) => !!(h['barra_counter_session'] || /barracuda/i.test(h['server'] || ''))],
	['ModSecurity', (_h, b) => /mod.?security|NAXSI_FMT/i.test(b)],
	['Fortinet FortiWeb', (h, _b) => !!(h['x-fw-hash'] || h['x-fw-type'] || /fortigate|fortiweb/i.test(h['server'] || ''))],
	['Wordfence', (_h, b) => /generated by wordfence/i.test(b)],
	['Qrator', (h, _b) => !!(h['x-qrator-request-id'])],
	['DDoS-Guard', (h, _b) => /ddos-?guard/i.test(h['server'] || '')],
	['Wallarm', (h, _b) => !!(h['x-wallarm-node'] || h['x-wallarm-request-id'])],
	['Nginx Ingress WAF', (h, _b) => !!(h['x-kong-request-id'] || (h['server'] || '').startsWith('kong'))],
];
async function wafRows(ctx, domain) {
	const r = await frontPage(ctx, domain);
	let found = WAF_SIGNS.filter(([, chk]) => chk(r.headers, r.body)).map(([n]) => n);
	if (!found.length) {
		try {
			const probe = await fetchRaw('https://' + domain + '/__waf_probe__' + Math.random().toString(36).slice(2), { limit: 65536, timeout: 10000 });
			found = WAF_SIGNS.filter(([, chk]) => chk(probe.headers, probe.body)).map(([n]) => n);
		} catch (e) { /* probe failed */ }
	}
	if (!found.length) return [row('WAF/CDN', 'признаков защиты не обнаружено — не означает, что её нет', '', 'ok')];
	return [row('WAF/CDN', found.join(', '), '', 'warn')];
}

// ---------------------------------------------------------------- page crawler: emails, phones, socials from the front page
const CRAWL_EMAIL_RE = /\b[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{2,255}\.[a-zA-Z]{2,24}\b/g;
const CRAWL_SOCIAL = [
	['ВКонтакте', 'vk.com'], ['Telegram', 't.me'], ['Instagram', 'instagram.com'],
	['YouTube', 'youtube.com'], ['Facebook', 'facebook.com'], ['Twitter/X', 'twitter.com'],
	['Twitter/X', 'x.com'], ['TikTok', 'tiktok.com'], ['OK.ru', 'ok.ru'],
	['LinkedIn', 'linkedin.com'], ['GitHub', 'github.com'], ['Boosty', 'boosty.to'],
];
async function crawlRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const html = front.body;
	const rows = [];
	// emails from mailto: links and text
	const emails = new Set();
	for (const m of html.matchAll(/href\s*=\s*["']mailto:([^"'?]+)/gi)) emails.add(m[1].trim().toLowerCase());
	for (const e of (html.match(CRAWL_EMAIL_RE) || [])) { const low = e.toLowerCase(); if (!/\.(png|jpg|gif|svg|css|js|woff|ico)$/i.test(low)) emails.add(low); }
	for (const e of [...emails].slice(0, 15)) rows.push(row('Email', e, 'mailto:' + e));
	// phone: tel: links
	for (const m of html.matchAll(/href\s*=\s*["']tel:([^"']+)/gi)) rows.push(row('Телефон', m[1].trim(), 'tel:' + m[1].trim()));
	// social media links
	const seenSocial = new Set();
	for (const m of html.matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			for (const [name, host] of CRAWL_SOCIAL) {
				if (!seenSocial.has(host) && (u.hostname === host || u.hostname.endsWith('.' + host))) {
					seenSocial.add(host);
					rows.push(row(name, u.pathname.replace(/^\//, '') || u.hostname, u.href));
				}
			}
		} catch (e) { /* not a URL */ }
	}
	// link counts
	const internal = new Set(), external = new Set();
	for (const m of html.matchAll(/href\s*=\s*["']([^"'#?]+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			if (!['http:', 'https:'].includes(u.protocol)) continue;
			if (u.hostname === domain || u.hostname.endsWith('.' + domain)) internal.add(u.pathname);
			else if (!seenSocial.has(u.hostname)) external.add(u.hostname);
		} catch (e) { /* not a URL */ }
	}
	rows.push(row('Внутренних ссылок', String(internal.size)));
	for (const h of [...external].slice(0, 12)) rows.push(row('Внешний ресурс', h, 'https://' + h + '/'));
	if (!rows.length) rows.push(row('Краулер', 'на главной странице ничего не найдено'));
	return rows;
}

// ---------------------------------------------------------------- deep crawler: follow internal links up to 2 levels, harvest everything
async function deepCrawlRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const emails = new Set(), phones = new Set(), forms = [], interestingPaths = new Set(), socials = new Set();

	function harvest(html, pageUrl) {
		for (const m of html.matchAll(/href\s*=\s*["']mailto:([^"'?]+)/gi)) emails.add(m[1].trim().toLowerCase());
		for (const e of (html.match(CRAWL_EMAIL_RE) || [])) { const low = e.toLowerCase(); if (!/\.(png|jpg|gif|svg|css|js|woff|ico)$/i.test(low)) emails.add(low); }
		for (const m of html.matchAll(/href\s*=\s*["']tel:([^"']+)/gi)) phones.add(m[1].trim());
		for (const m of html.matchAll(/\+7[\s()\-—–]*\d{3}[\s()\-—–]*\d{3}[\s()\-—–]*\d{2}[\s()\-—–]*\d{2}|\b8[\s()\-—–]*\d{3}[\s()\-—–]*\d{7}/g)) phones.add(m[0].replace(/\s+/g, ' ').trim());
		for (const m of html.matchAll(/<form[^>]*(?:action\s*=\s*["']([^"']+)["'])?[^>]*>/gi)) {
			const action = (m[1] || pageUrl).trim();
			const hasPass = /<input[^>]*type\s*=\s*["']password["']/i.test(html);
			const method = (/method\s*=\s*["'](post|get)/i.exec(m[0]) || ['', 'GET'])[1].toUpperCase();
			forms.push({ url: action, method, hasPass });
		}
		for (const [name, host] of CRAWL_SOCIAL) {
			for (const m of html.matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
				try { const u = new URL(m[1], pageUrl); if (u.hostname === host || u.hostname.endsWith('.' + host)) { socials.add(name + ': ' + u.href); break; } } catch (e) { /* not a URL */ }
			}
		}
	}

	harvest(front.body, baseUrl);

	// collect internal links and crawl up to 20 more pages
	const toVisit = new Set(), visited = new Set([baseUrl]);
	for (const m of front.body.matchAll(/href\s*=\s*["']([^"'#?]+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			if (['http:', 'https:'].includes(u.protocol) && (u.hostname === domain || u.hostname.endsWith('.' + domain))) {
				const norm = u.origin + u.pathname;
				if (!visited.has(norm)) toVisit.add(norm);
				const p = u.pathname.toLowerCase();
				if (/admin|login|register|signup|dashboard|control|panel|manage|wp-admin|phpmyadmin/i.test(p)) interestingPaths.add(norm);
			}
		} catch (e) { /* not a URL */ }
	}
	const batch = [...toVisit].slice(0, 20);
	await pool(batch, 4, async (url) => {
		if (visited.has(url)) return;
		visited.add(url);
		try {
			const r = await fetchRaw(url, { limit: 524288, timeout: 12000 });
			if (r.status === 200 && /text\/html/i.test(r.headers['content-type'] || '')) harvest(r.body, url);
		} catch (e) { /* skip */ }
	});

	const rows = [];
	rows.push(row('Страниц просмотрено', String(visited.size)));
	for (const e of [...emails].slice(0, 20)) rows.push(row('Email', e, 'mailto:' + e));
	for (const p of [...phones].slice(0, 15)) rows.push(row('Телефон', p));
	for (const s of [...socials].slice(0, 20)) { const [name, url] = s.split(': '); rows.push(row(name, url, url)); }
	for (const p of [...interestingPaths].slice(0, 15)) rows.push(row('Интересная страница', p.replace(/^https?:\/\/[^/]+/, ''), p, 'warn'));
	const withPass = forms.filter((f) => f.hasPass);
	for (const f of withPass.slice(0, 10)) rows.push(row('Форма с паролем', f.method + ' ' + (f.url.replace(/^https?:\/\/[^/]+/, '') || '/'), f.url, 'warn'));
	const noPass = forms.filter((f) => !f.hasPass);
	rows.push(row('Форм всего', String(forms.length) + ' (с паролем: ' + withPass.length + ', без: ' + noPass.length + ')'));
	if (!rows.length) rows.push(row('Краулер', 'ничего не найдено'));
	return rows;
}

// ---------------------------------------------------------------- SQL injection and XSS probes (audit group, only with permission)
const SQL_ERRORS = /SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|Microsoft.*ODBC.*Driver|Unclosed quotation mark|SQLSTATE|sqlite3\.OperationalError|You have an error in your SQL|Division by zero|Incorrect syntax near|near ".*": syntax error|Warning.*mysql_|warning.*pg_query|JDBC|JdbcSQLException/i;
const XSS_MARKER = '__xss_bos__';
async function sqlXssRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const rows = [];

	// collect URL params from links on the front page
	const paramUrls = new Set();
	for (const m of front.body.matchAll(/href\s*=\s*["']([^"']+\?[^"']+)["']/gi)) {
		try {
			const u = new URL(m[1], baseUrl);
			if (u.hostname === domain || u.hostname.endsWith('.' + domain)) paramUrls.add(u);
		} catch (e) { /* not a URL */ }
	}
	// also try common param patterns on the base URL
	const probeBase = new URL(baseUrl);
	for (const param of ['id', 'page', 'q', 'search', 'cat', 'article']) {
		const u = new URL(baseUrl);
		u.searchParams.set(param, 'probe');
		paramUrls.add(u);
	}

	const sqlFound = [], xssFound = [];
	await pool([...paramUrls].slice(0, 25), 4, async (u) => {
		// SQL probe: replace each param value with a quote
		for (const [k] of u.searchParams) {
			try {
				const probeUrl = new URL(u.toString());
				probeUrl.searchParams.set(k, "'");
				const r = await fetchRaw(probeUrl.toString(), { limit: 131072, timeout: 10000 });
				if (r.status < 500 && SQL_ERRORS.test(r.body)) sqlFound.push(probeUrl.pathname + '?' + k + '=\'');
			} catch (e) { /* skip */ }
			try {
				const probeUrl2 = new URL(u.toString());
				probeUrl2.searchParams.set(k, XSS_MARKER);
				const r2 = await fetchRaw(probeUrl2.toString(), { limit: 131072, timeout: 10000 });
				if (r2.status < 500 && r2.body.includes(XSS_MARKER) && /<[^>]*__xss_bos__/i.test(r2.body)) xssFound.push(probeUrl2.pathname + '?' + k + '=<...>');
			} catch (e) { /* skip */ }
		}
	});

	// collect forms and probe them
	const formMatches = [...front.body.matchAll(/<form[^>]*>([\s\S]{0,4096}?)<\/form>/gi)];
	for (const fm of formMatches.slice(0, 8)) {
		const actionM = /action\s*=\s*["']([^"']+)["']/i.exec(fm[0]);
		const action = actionM ? new URL(actionM[1], baseUrl).toString() : baseUrl;
		const inputs = [...fm[1].matchAll(/name\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
		if (!inputs.length) continue;
		try {
			const qs = inputs.map((n) => enc(n) + '=' + enc("'")).join('&');
			const r = await fetchRaw(action + '?' + qs, { limit: 131072, timeout: 10000 });
			if (r.status < 500 && SQL_ERRORS.test(r.body)) sqlFound.push('form ' + new URL(action).pathname + ' → ' + inputs[0]);
		} catch (e) { /* skip */ }
	}

	if (sqlFound.length) for (const f of sqlFound.slice(0, 10)) rows.push(row('SQL-ошибка в ответе', f, '', 'bad'));
	else rows.push(row('SQL-инъекция', 'в проверенных параметрах SQL-ошибок не обнаружено', '', 'ok'));
	if (xssFound.length) for (const f of xssFound.slice(0, 10)) rows.push(row('XSS: маркер отразился', f, '', 'bad'));
	else rows.push(row('XSS-отражение', 'в проверенных параметрах маркер не отразился', '', 'ok'));
	rows.push(row('Проверено URL', String([...paramUrls].length) + ', форм: ' + formMatches.length));
	return rows;
}

// ---------------------------------------------------------------- directory listing probe
const DIR_PATHS = ['/uploads/', '/images/', '/img/', '/files/', '/backup/', '/logs/', '/tmp/', '/temp/', '/old/', '/data/', '/export/', '/archive/', '/static/', '/assets/', '/media/'];
async function dirListRows(ctx, domain) {
	const found = await pool(DIR_PATHS, 6, async (path) => {
		try {
			const r = await fetchRaw('https://' + domain + path, { limit: 65536, timeout: 8000 });
			if (r.status === 200 && /<a href="[^"]*\.[a-z0-9]{1,8}"/i.test(r.body) && /Index of|directory listing|Parent Directory/i.test(r.body)) return row(path, 'листинг открыт: видны все файлы папки', 'https://' + domain + path, 'bad');
		} catch (e) { /* skip */ }
		return null;
	});
	const rows = found.filter(Boolean);
	if (!rows.length) return [row('Листинг папок', 'из ' + DIR_PATHS.length + ' частых папок открытых не найдено', '', 'ok')];
	return rows;
}

// ---------------------------------------------------------------- audit: only for your own site or with the owner's permission
// A finding is the fact that a file is reachable. What is in it is looked at only to tell a real file from a
// "not found" page; it is not shown and not kept.
const PATHS = [
	// config and secrets
	['/.env', (b) => /^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(b), 'файл настроек с паролями и ключами'],
	['/.env.local', (b) => /[A-Z_]{3,}=/.test(b), 'локальный файл настроек'],
	['/.env.backup', (b) => /[A-Z_]{3,}=/.test(b), 'резервная копия файла настроек'],
	['/.env.production', (b) => /[A-Z_]{3,}=/.test(b), 'настройки для продакшна'],
	// version control
	['/.git/HEAD', (b) => /^ref: refs\//.test(b), 'папка .git: можно скачать исходный код и историю'],
	['/.git/config', (b) => /^\[core\]/m.test(b), 'настройки репозитория'],
	['/.svn/wc.db', (b) => b.startsWith('SQLite format 3'), 'служебная база Subversion'],
	['/.hg/store/00changelog.i', (b) => b.length > 0, 'репозиторий Mercurial'],
	// system files
	['/.DS_Store', (b) => b.slice(4, 8) === 'Bud1', 'список файлов папки с macOS'],
	['/.htpasswd', (b) => /^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\})/m.test(b), 'файл с хэшами паролей'],
	['/.htaccess', (b) => /^\s*(Options|RewriteEngine|AuthType|Require)\s/im.test(b), 'конфигурация Apache (может содержать правила или пароли)'],
	// CMS
	['/wp-config.php.bak', (b) => /DB_PASSWORD/.test(b), 'копия настроек WordPress'],
	['/wp-config.php~', (b) => /DB_PASSWORD/.test(b), 'временная копия настроек WordPress'],
	['/config.php.bak', (b) => /<\?php/.test(b), 'копия настроек PHP'],
	['/configuration.php.bak', (b) => /JConfig/.test(b), 'резервная копия настроек Joomla'],
	// databases / backups
	['/backup.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/dump.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/database.sql', (b) => /(CREATE TABLE|INSERT INTO)/i.test(b), 'дамп базы данных'],
	['/backup.zip', (b) => b.startsWith('PK\u0003\u0004'), 'архив с резервной копией'],
	['/backup.tar.gz', (b) => b.startsWith('\u001f\u008b'), 'архив с резервной копией'],
	['/site.sql', (b) => /(CREATE TABLE|INSERT INTO)/i.test(b), 'дамп базы данных'],
	// PHP diagnostics
	['/phpinfo.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'страница phpinfo с настройками сервера'],
	['/info.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'страница phpinfo с настройками сервера'],
	['/test.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'тестовая страница PHP'],
	// server diagnostics
	['/server-status', (b) => /Apache Server Status/i.test(b), 'статус сервера Apache'],
	['/server-info', (b) => /Apache Server Information/i.test(b), 'информация о сервере Apache'],
	['/nginx-status', (b) => /Active connections:/i.test(b), 'статистика Nginx'],
	// Spring Boot Actuator
	['/actuator/env', (b) => /"propertySources"/.test(b), 'настройки приложения Spring'],
	['/actuator/health', (b) => /"status"\s*:\s*"(UP|DOWN)"/.test(b), 'служебная проверка Spring'],
	['/actuator/mappings', (b) => /"dispatcherServlets"/.test(b), 'маршруты Spring MVC'],
	['/actuator/logfile', (b) => /\d{4}-\d{2}-\d{2}/.test(b), 'лог-файл Spring'],
	// API docs
	['/swagger.json', (b) => /"(swagger|openapi)"\s*:/.test(b), 'описание API'],
	['/openapi.json', (b) => /"openapi"\s*:/.test(b), 'описание API'],
	['/swagger-ui.html', (b) => /swagger/i.test(b), 'страница Swagger UI'],
	['/api/swagger.json', (b) => /"(swagger|openapi)"\s*:/.test(b), 'описание API'],
	['/graphql', (b) => /"data"/.test(b) || /"errors"/.test(b), 'GraphQL-эндпоинт (возможно открытый)'],
	// CI/CD and infra
	['/.gitlab-ci.yml', (b) => /stages:|script:/i.test(b), 'конфигурация CI/CD GitLab'],
	['/Jenkinsfile', (b) => /pipeline|agent|stages/i.test(b), 'конфигурация Jenkins'],
	['/.travis.yml', (b) => /language:|script:/i.test(b), 'конфигурация Travis CI'],
	['/docker-compose.yml', (b) => /services:|version:/i.test(b), 'конфигурация Docker Compose'],
	['/Dockerfile', (b) => /FROM |RUN |COPY /i.test(b), 'Dockerfile с инструкциями сборки'],
	// log files
	['/error.log', (b) => /\[(error|warn|notice)\]/i.test(b) || /PHP (Fatal|Warning|Notice)/i.test(b), 'лог ошибок сервера'],
	['/access.log', (b) => /"GET |"POST /i.test(b), 'лог доступа'],
	['/debug.log', (b) => /\d{4}-\d{2}-\d{2}/.test(b), 'отладочный лог'],
	// admin panels
	['/phpmyadmin/', (b) => /phpMyAdmin|phpmyadmin/i.test(b), 'phpMyAdmin — интерфейс управления базой данных'],
	['/pma/', (b) => /phpMyAdmin|phpmyadmin/i.test(b), 'phpMyAdmin — интерфейс управления базой данных'],
	['/adminer.php', (b) => /Adminer/i.test(b), 'Adminer — интерфейс управления базой данных'],
	['/admin/', (b) => /<form|login|password/i.test(b), 'страница администрирования'],
];
const MINOR = /health|swagger|openapi|DS_Store|Jenkinsfile|travis|graphql|Dockerfile|docker-compose|access\.log|debug\.log|info\.php|test\.php|adminer|pma\//;
async function exposedRows(ctx, domain) {
	let answered = 0;
	const found = await pool(PATHS, 4, async ([path, real, what]) => {
		try {
			const r = await fetchRaw('https://' + domain + path, { limit: 4096 });
			answered++;
			return r.status === 200 && real(r.body) ? row(path, what, 'https://' + domain + path, MINOR.test(path) ? 'warn' : 'bad') : null;
		} catch (e) { return null; }
	});
	if (!answered) throw new Error('сайт не ответил ни на один запрос');
	const rows = found.filter(Boolean);
	return rows.length ? rows : [row('Служебные файлы', 'из ' + PATHS.length + ' частых путей открытых не найдено (ответов: ' + answered + ')', '', 'ok')];
}

const SECRETS = [
	['Ключ Google API', /AIza[0-9A-Za-z_-]{35}/g, 'warn'], ['Токен GitHub', /\b(gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})/g, 'bad'], ['Ключ доступа AWS', /\bAKIA[0-9A-Z]{16}\b/g, 'bad'],
	['Секретный ключ Stripe', /\bsk_live_[0-9A-Za-z]{20,}/g, 'bad'], ['Токен Slack', /\bxox[baprs]-[0-9A-Za-z-]{20,}/g, 'bad'], ['Токен Telegram-бота', /\b\d{8,10}:AA[0-9A-Za-z_-]{33}\b/g, 'bad'],
	['Ключ SendGrid', /\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b/g, 'bad'], ['Приватный ключ', /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g, 'bad'], ['Ключ OpenAI', /\bsk-(proj-)?[0-9A-Za-z_-]{40,}/g, 'bad'],
];
// enough to find the key in the owner's code, not enough to use it
const mask = (s) => s.slice(0, 6) + '…' + ' (' + s.length + ' символов)';
function secretsIn(text) {
	const out = [];
	for (const [name, re, level] of SECRETS) for (const v of new Set(text.match(re) || [])) out.push({ name, level, shown: mask(v) });
	return out;
}
// only scripts served by the checked domain: a permission for one site does not cover somebody else's server
function ownScripts(html, base, domain) {
	const out = new Set();
	for (const m of html.matchAll(/<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']/gi)) {
		try { const u = new URL(m[1], base); if (/^https?:$/.test(u.protocol) && (u.hostname === domain || u.hostname.endsWith('.' + domain))) out.add(u.toString()); } catch (e) { /* not an address */ }
	}
	return [...out];
}
async function scriptKeyRows(ctx, domain) {
	const front = await frontPage(ctx, domain), base = front.chain[front.chain.length - 1].url;
	const scripts = ownScripts(front.body, base, domain).slice(0, 25);
	const rows = secretsIn(front.body).map((s) => row(s.name, s.shown + ' в коде главной страницы', base, s.level));
	let read = 0;
	await pool(scripts, 4, async (url) => {
		try { const r = await follow(url, { limit: 3 * 1048576, timeout: 20000 }); if (r.status !== 200) return; read++; for (const s of secretsIn(r.body)) rows.push(row(s.name, s.shown + ' в ' + new URL(url).pathname, url, s.level)); } catch (e) { /* one script less */ }
	});
	return rows.length ? rows : [row('Ключи в коде', 'не найдены; прочитано своих скриптов: ' + read + ' из ' + scripts.length, '', 'ok')];
}

async function corsRows(ctx, domain) {
	const probe = 'https://cors-check.invalid';
	const r = await follow('https://' + domain + '/', { limit: 0, headers: { Origin: probe } });
	const allow = header(r, 'access-control-allow-origin'), creds = /true/i.test(header(r, 'access-control-allow-credentials'));
	if (allow === probe) return [row('CORS', creds ? 'сайт пускает любой чужой адрес вместе с cookie пользователя' : 'сайт повторяет любой присланный адрес', '', creds ? 'bad' : 'warn')];
	if (allow === 'null') return [row('CORS', 'разрешён источник null', '', 'warn')];
	if (allow === '*') return [row('CORS', 'главная страница открыта для чтения с любых сайтов (без cookie)', '', 'warn')];
	return [row('CORS', allow ? 'разрешён только ' + allow : 'чужим сайтам главная страница не открыта', '', 'ok')];
}
async function methodRows(ctx, domain) {
	const r = await fetchRaw('https://' + domain + '/', { method: 'OPTIONS', limit: 0 });
	const allow = header(r, 'allow') || header(r, 'access-control-allow-methods');
	if (!allow) return [row('Методы', 'сервер их не перечисляет')];
	return [row('Методы', allow, '', /\b(PUT|DELETE|TRACE|CONNECT)\b/i.test(allow) ? 'warn' : 'ok')];
}

// a name that points to a hosting service where nobody holds it any more can be claimed by a stranger
const TAKEOVER = [
	['GitHub Pages', /\.github\.io$/, "There isn't a GitHub Pages site here"], ['Amazon S3', /\.s3[.-][a-z0-9.-]*amazonaws\.com$|\.s3\.amazonaws\.com$/, 'NoSuchBucket'], ['Heroku', /\.(herokuapp|herokudns)\.com$/, 'No such app'],
	['Shopify', /\.myshopify\.com$/, 'Sorry, this shop is currently unavailable'], ['Surge', /\.surge\.sh$/, 'project not found'], ['Fastly', /\.fastly\.net$/, 'Fastly error: unknown domain'], ['Tumblr', /\.tumblr\.com$/, "Whatever you were looking for doesn't currently exist"],
	['Bitbucket', /\.bitbucket\.io$/, 'Repository not found'], ['Ghost', /\.ghost\.io$/, 'The thing you were looking for is no longer here'], ['Zendesk', /\.zendesk\.com$/, 'Help Center Closed'], ['Azure', /\.(azurewebsites|cloudapp|trafficmanager|blob\.core\.windows)\.(net|com)$/, ''],
];
async function takeoverRows(ctx, domain) {
	const { names, silent } = await allSubdomains(domain);
	const list = [domain, ...names].slice(0, 80);
	const found = await pool(list, 6, async (host) => {
		try {
			const target = ((await dns(host, 'CNAME'))[0] || '').replace(/\.$/, '').toLowerCase();
			const svc = target && TAKEOVER.find(([, re]) => re.test(target));
			if (!svc) return null;
			const gone = !(await dnsAsk(target, 'A')).exists;
			let marker = false;
			if (!gone && svc[2]) { try { marker = (await follow('http://' + host + '/', { limit: 32768 })).body.includes(svc[2]); } catch (e) { /* no page */ } }
			if (gone) return row(host, 'ведёт на ' + target + ' (' + svc[0] + '), а такого имени больше нет', '', 'bad');
			return marker ? row(host, 'ведёт на ' + target + ': ' + svc[0] + ' отвечает, что такой страницы никто не занял', '', 'bad') : null;
		} catch (e) { return null; }
	});
	const rows = found.filter(Boolean);
	if (!rows.length) rows.push(row('Перехват поддоменов', 'признаков не найдено; проверено имён: ' + list.length + (names.length + 1 > list.length ? ' из ' + (names.length + 1) : ''), '', 'ok'));
	if (silent.length) rows.push(row('Список имён неполный', silent.join('; '), '', 'warn'));
	return rows;
}
