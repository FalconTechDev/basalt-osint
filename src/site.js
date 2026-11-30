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
	['jQuery', /jquery[-.\d]*(\.min)?\.js/i], ['Bootstrap', /bootstrap[-.\d]*(\.min)?\.(js|css)/i], ['Google Analytics', /googletagmanager\.com|google-analytics\.com/i], ['Яндекс Метрика', /mc\.yandex\.ru\/metrika/i], ['Cloudflare Turnstile', /challenges\.cloudflare\.com/i], ['reCAPTCHA', /google\.com\/recaptcha/i],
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

// ---------------------------------------------------------------- audit: only for your own site or with the owner's permission
// A finding is the fact that a file is reachable. What is in it is looked at only to tell a real file from a
// "not found" page; it is not shown and not kept.
const PATHS = [
	['/.env', (b) => /^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=/m.test(b), 'файл настроек с паролями и ключами'],
	['/.git/HEAD', (b) => /^ref: refs\//.test(b), 'папка .git: можно скачать исходный код и историю'],
	['/.git/config', (b) => /^\[core\]/m.test(b), 'настройки репозитория'],
	['/.svn/wc.db', (b) => b.startsWith('SQLite format 3'), 'служебная база Subversion'],
	['/.DS_Store', (b) => b.slice(4, 8) === 'Bud1', 'список файлов папки с macOS'],
	['/wp-config.php.bak', (b) => /DB_PASSWORD/.test(b), 'копия настроек WordPress'],
	['/config.php.bak', (b) => /<\?php/.test(b), 'копия настроек PHP'],
	['/backup.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/dump.sql', (b) => /(CREATE TABLE|INSERT INTO|mysqldump)/i.test(b), 'дамп базы данных'],
	['/backup.zip', (b) => b.startsWith('PK\u0003\u0004'), 'архив с резервной копией'],
	['/phpinfo.php', (b) => /<title>phpinfo\(\)|PHP Version \d/i.test(b), 'страница phpinfo с настройками сервера'],
	['/server-status', (b) => /Apache Server Status/i.test(b), 'статус сервера Apache'],
	['/actuator/env', (b) => /"propertySources"/.test(b), 'настройки приложения Spring'],
	['/actuator/health', (b) => /"status"\s*:\s*"(UP|DOWN)"/.test(b), 'служебная проверка Spring'],
	['/swagger.json', (b) => /"(swagger|openapi)"\s*:/.test(b), 'описание API'],
	['/openapi.json', (b) => /"openapi"\s*:/.test(b), 'описание API'],
	['/.htpasswd', (b) => /^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\})/m.test(b), 'файл с хэшами паролей'],
];
const MINOR = /health|swagger|openapi|DS_Store/;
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
