// ---------------------------------------------------------------- kali-style active checks (audit group, needs permission)
// TCP connect port scanner — checks whether a port accepts connections, nothing more
const COMMON_PORTS = [
	[21, 'FTP'], [22, 'SSH'], [23, 'Telnet'], [25, 'SMTP'], [53, 'DNS'],
	[80, 'HTTP'], [81, 'HTTP-alt'], [110, 'POP3'], [143, 'IMAP'], [443, 'HTTPS'],
	[445, 'SMB'], [587, 'SMTP-TLS'], [993, 'IMAPS'], [995, 'POP3S'],
	[1433, 'MSSQL'], [1521, 'Oracle'], [2375, 'Docker API'], [2376, 'Docker TLS'],
	[3000, 'Grafana/Node'], [3306, 'MySQL'], [3389, 'RDP'], [4444, 'Metasploit'],
	[5000, 'Flask/UPnP'], [5432, 'PostgreSQL'], [5601, 'Kibana'],
	[6379, 'Redis'], [7474, 'Neo4j'], [8080, 'HTTP-alt'], [8443, 'HTTPS-alt'],
	[8888, 'Jupyter'], [9000, 'SonarQube/PHP-FPM'], [9090, 'Prometheus'],
	[9200, 'Elasticsearch'], [9300, 'Elasticsearch cluster'], [27017, 'MongoDB'],
	[27018, 'MongoDB'], [50070, 'Hadoop NameNode'], [50000, 'Jenkins agent'],
];
function tcpConnect(host, port, timeoutMs) {
	return new Promise((resolve) => {
		const net = node('net');
		const sock = net.createConnection({ host, port, family: 4 });
		const timer = setTimeout(() => { sock.destroy(); resolve(false); }, timeoutMs);
		sock.once('connect', () => { clearTimeout(timer); sock.destroy(); resolve(true); });
		sock.once('error', () => { clearTimeout(timer); resolve(false); });
	});
}
async function portScanRows(domain) {
	const ips = await (async () => {
		try { return (await dns(domain, 'A')).filter((ip) => !isLocalIp(ip)).slice(0, 2); } catch (e) { return []; }
	})();
	if (!ips.length) throw new Error('не удалось получить IP-адрес домена');
	const ip = ips[0];
	const open = await pool(COMMON_PORTS, 10, async ([port, label]) => {
		const ok = await tcpConnect(ip, port, 2500);
		return ok ? row(label, 'порт ' + port + ' открыт', '', [2375, 2376, 23, 4444].includes(port) ? 'bad' : 'warn') : null;
	});
	const found = open.filter(Boolean);
	const rows = [row('Сканировался адрес', ip + ' (только TCP-коннект, не глубокий анализ)')];
	if (!found.length) rows.push(row('Открытых портов не найдено', 'из ' + COMMON_PORTS.length + ' проверенных', '', 'ok'));
	return [...rows, ...found];
}

// ---------------------------------------------------------------- Nuclei-style vulnerability templates
// Each template: [id, title, probe_path, check(status, body, headers), severity, description]
// All checks are based on publicly known, documented misconfigurations — nothing exploitative is sent.
const NUCLEI = [
	// exposed service UIs
	['grafana-login', 'Grafana', '/login', (s, b) => s === 200 && /grafana|<title>Grafana/i.test(b), 'warn', 'открытый интерфейс Grafana — проверьте, нужна ли авторизация'],
	['kibana-ui', 'Kibana', '/app/home', (s, b) => s === 200 && /kibana/i.test(b), 'warn', 'интерфейс Kibana доступен'],
	['jenkins-ui', 'Jenkins', '/login', (s, b) => s === 200 && /<title>Jenkins/i.test(b), 'warn', 'интерфейс Jenkins доступен'],
	['jupyter-nb', 'Jupyter Notebook', '/tree', (s, b) => s === 200 && /jupyter|ipython/i.test(b), 'bad', 'Jupyter Notebook без авторизации — выполнение произвольного кода'],
	['prometheus-metrics', 'Prometheus /metrics', '/metrics', (s, b) => s === 200 && /# HELP |# TYPE /m.test(b), 'warn', 'открытая страница метрик Prometheus: внутренние данные о сервисах'],
	['redis-commander', 'Redis Commander', '/redis', (s, b) => s === 200 && /redis commander/i.test(b), 'bad', 'Redis Commander без авторизации'],
	['mongo-express', 'Mongo Express', '/db', (s, b) => s === 200 && /mongo express/i.test(b), 'bad', 'Mongo Express без авторизации'],
	['h2-console', 'H2 Console', '/h2-console', (s, b) => s === 200 && /H2 Console/i.test(b), 'bad', 'H2 Console — прямой доступ к базе данных'],
	['jboss-console', 'JBoss Admin Console', '/jmx-console', (s, b) => s === 200 && /JMX MBean View/i.test(b), 'bad', 'JBoss JMX Console — выполнение произвольного кода'],
	['sonarqube', 'SonarQube', '/sessions/new', (s, b) => s === 200 && /SonarQube/i.test(b), 'warn', 'SonarQube доступен'],
	['druid-console', 'Apache Druid', '/unified-console.html', (s, b) => s === 200 && /druid/i.test(b), 'warn', 'Apache Druid консоль'],
	['django-debug', 'Django Debug Page', '/debug', (s, b) => s === 200 && /Django Framework Debugger/i.test(b), 'bad', 'Django в режиме DEBUG — видна вся конфигурация'],
	['spring-trace', 'Spring Boot /trace', '/trace', (s, b) => s === 200 && /"timestamp"/.test(b) && /"method"/.test(b), 'warn', 'полный лог запросов Spring Boot'],
	['spring-beans', 'Spring Boot /beans', '/beans', (s, b) => s === 200 && /"bean"/.test(b) && /"scope"/.test(b), 'warn', 'граф бинов Spring'],
	['spring-dump', 'Spring Boot /dump', '/dump', (s, b) => s === 200 && /"threadName"/.test(b), 'warn', 'дамп потоков Spring'],
	['laravel-debug', 'Laravel Debug', '/_ignition/health-check', (s, b) => s === 200 && /can_execute_commands/.test(b), 'bad', 'Laravel Ignition — возможно CVE-2021-3129'],
	['rails-info', 'Rails /rails/info', '/rails/info/properties', (s, b) => s === 200 && /Rails.root/.test(b), 'bad', 'Rails свойства приложения видны'],
	['webpack-jsonp', 'Webpack bundle', '/webpack-stats.json', (s, b) => s === 200 && /"chunks"/.test(b), 'warn', 'статистика сборки Webpack — видна структура проекта'],
	['docker-api', 'Docker API', '/v1.24/info', (s, b) => s === 200 && /"DockerRootDir"/.test(b), 'bad', 'Docker API открыт без авторизации'],
	['kubernetes-api', 'Kubernetes API', '/api/v1/namespaces', (s, b) => s === 200 && /"apiVersion"/.test(b), 'bad', 'Kubernetes API без авторизации'],
	['consul-ui', 'Consul UI', '/v1/agent/self', (s, b) => s === 200 && /"Config"/.test(b) && /"NodeName"/.test(b), 'bad', 'HashiCorp Consul без авторизации'],
	['vault-ui', 'Vault UI', '/v1/sys/health', (s, b) => s === 200 && /"initialized"/.test(b), 'warn', 'HashiCorp Vault health endpoint открыт'],
	['airflow-ui', 'Apache Airflow', '/health', (s, b) => s === 200 && /"scheduler"/.test(b) && /"status"/.test(b), 'warn', 'Apache Airflow health endpoint'],
	['git-inforefs', '.git/info/refs', '/.git/info/refs?service=git-upload-pack', (s, b) => s === 200 && /# service=git-upload-pack/.test(b), 'bad', 'открытый git-репозиторий: клонируется командой git clone'],
	['aws-metadata', 'AWS metadata', '/latest/meta-data/', (s, b) => s === 200 && /ami-id|instance-type|local-ipv4/.test(b), 'bad', 'AWS metadata endpoint доступен — SSRF или неверная привязка'],
	// CVE-specific paths
	['cve-2021-41773', 'CVE-2021-41773 Apache', '/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd', (s, b) => s === 200 && /root:x:0:/.test(b), 'bad', 'Path Traversal в Apache 2.4.49 (CVE-2021-41773)'],
	['cve-2021-26084', 'CVE-2021-26084 Confluence', '/setup/setupadministrator.action', (s, b) => s === 200 && /Confluence/.test(b), 'bad', 'Confluence OGNL injection setup page'],
	['cve-2022-22965', 'Spring4Shell', '/actuator', (s, b, h) => s === 200 && /"_links"/.test(b) && /spring/i.test(h['x-application-context'] || h['server'] || ''), 'warn', 'Spring Boot Actuator открыт — возможно Spring4Shell (CVE-2022-22965)'],
	['log4shell-indicator', 'Log4Shell indicator', '/login', (s, b, h) => /\$\{jndi:/i.test(Object.values(h).join(' ')), 'bad', 'сервер отражает JNDI в заголовках — возможно CVE-2021-44228'],
];
async function nucleiRows(ctx, domain) {
	const results = await pool(NUCLEI, 6, async ([id, name, path, check, severity, desc]) => {
		try {
			const r = await fetchRaw('https://' + domain + path, { limit: 131072, timeout: 10000 });
			if (check(r.status, r.body, r.headers)) return row(name, desc, 'https://' + domain + path, severity);
		} catch (e) { /* skip */ }
		return null;
	});
	const found = results.filter(Boolean);
	if (!found.length) return [row('Nuclei-шаблоны', 'из ' + NUCLEI.length + ' проверок — ничего не сработало', '', 'ok')];
	return found;
}

// ---------------------------------------------------------------- JS endpoint and secret extractor (passive, just reads JS)
const API_PATH_RE = /["'`](\/(?:api|v\d|graphql|rest|rpc|internal|private|admin|auth|oauth)[/\w.\-?=%&]{1,120})["'`]/g;
const INTERNAL_URL_RE = /["'`](https?:\/\/(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)[^"'`\s]{3,100})["'`]/g;
async function jsEndpointsRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const scripts = ownScripts(front.body, baseUrl, domain).slice(0, 30);
	const paths = new Set(), internal = new Set(), allSecrets = [];
	// also scan front page inline scripts
	for (const m of front.body.matchAll(/<script[^>]*>([\s\S]{0,50000}?)<\/script>/gi)) {
		for (const p of (m[1].match(API_PATH_RE) || [])) paths.add(p.slice(1, -1));
		for (const u of (m[1].match(INTERNAL_URL_RE) || [])) internal.add(u.slice(1, -1));
		for (const s of secretsIn(m[1])) allSecrets.push(Object.assign(s, { where: 'inline' }));
	}
	let read = 0;
	await pool(scripts, 5, async (url) => {
		try {
			const r = await follow(url, { limit: 2 * 1048576, timeout: 20000 });
			if (r.status !== 200) return;
			read++;
			for (const p of (r.body.match(API_PATH_RE) || [])) paths.add(p.slice(1, -1));
			for (const u of (r.body.match(INTERNAL_URL_RE) || [])) internal.add(u.slice(1, -1));
			for (const s of secretsIn(r.body)) allSecrets.push(Object.assign(s, { where: new URL(url).pathname.split('/').pop() }));
		} catch (e) { /* skip */ }
	});
	const rows = [];
	rows.push(row('Скриптов прочитано', String(read) + ' из ' + scripts.length));
	for (const p of [...paths].slice(0, 40)) rows.push(row('API-путь', p, 'https://' + domain + p));
	for (const u of [...internal].slice(0, 15)) rows.push(row('Внутренний адрес', u, '', 'warn'));
	for (const s of allSecrets.slice(0, 20)) rows.push(row(s.name, s.shown + ' в ' + s.where, '', s.level));
	if (!rows.length || (rows.length === 1 && paths.size === 0)) rows.push(row('Эндпоинты', 'API-путей в скриптах не найдено'));
	return rows;
}

// ---------------------------------------------------------------- CVE from server banner
const BANNER_CVES = [
	[/nginx\/1\.([0-9]|1[0-6])\./i, 'warn', 'nginx < 1.17 — проверьте актуальность (CVE-2019-9511, CVE-2019-9513 и другие)', 'https://nginx.org/en/security_advisories.html'],
	[/nginx\/1\.1[01]\./i, 'bad', 'nginx 1.10–1.11 — критически устарел, множество CVE', 'https://nginx.org/en/security_advisories.html'],
	[/Apache\/2\.4\.4[0-8]\b/i, 'warn', 'Apache 2.4.40–2.4.48 — CVE-2021-40438 (SSRF через mod_proxy)', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-40438'],
	[/Apache\/2\.4\.49\b/i, 'bad', 'Apache 2.4.49 — CVE-2021-41773 (Path Traversal, активно эксплуатируется)', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-41773'],
	[/Apache\/2\.4\.50\b/i, 'bad', 'Apache 2.4.50 — CVE-2021-42013 (Path Traversal, обход фикса)', 'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-42013'],
	[/Apache\/2\.[0-3]\./i, 'bad', 'Apache 2.0–2.3 — снят с поддержки, множество CVE', 'https://httpd.apache.org/security/vulnerabilities_24.html'],
	[/Microsoft-IIS\/[1-9]\./i, 'warn', 'IIS — версия в заголовке, рекомендуется скрыть', 'https://support.microsoft.com/'],
	[/PHP\/[1-6]\.|PHP\/7\.[0-3]\./i, 'bad', 'PHP < 7.4 — снят с поддержки, множество CVE', 'https://www.php.net/supported-versions.php'],
	[/PHP\/7\.4\./i, 'warn', 'PHP 7.4 — снят с поддержки с 28.11.2022', 'https://www.php.net/supported-versions.php'],
	[/OpenSSL\/1\.0\./i, 'bad', 'OpenSSL 1.0.x — снят с поддержки, Heartbleed и другие CVE', 'https://www.openssl.org/news/vulnerabilities.html'],
	[/OpenSSL\/1\.1\.0/i, 'warn', 'OpenSSL 1.1.0 — снят с поддержки с 11.09.2019', 'https://www.openssl.org/'],
	[/Tomcat\/[1-8]\./i, 'warn', 'Apache Tomcat — версия видна в заголовке, рекомендуется скрыть; проверьте актуальность', 'https://tomcat.apache.org/security.html'],
	[/JBoss/i, 'bad', 'JBoss — версия видна, исторически множество RCE-уязвимостей', 'https://access.redhat.com/security/cve/'],
	[/WebLogic/i, 'warn', 'Oracle WebLogic — версия видна; регулярные критические CVE', 'https://www.oracle.com/security-alerts/'],
];
async function cveBannerRows(ctx, domain) {
	const r = await frontPage(ctx, domain);
	const srv = header(r, 'server') + ' ' + header(r, 'x-powered-by') + ' ' + header(r, 'x-aspnet-version');
	const rows = [];
	for (const [re, level, msg, link] of BANNER_CVES) if (re.test(srv)) rows.push(row('Версия в баннере', msg, link, level));
	if (!rows.length && srv.trim()) rows.push(row('Баннер сервера', srv.trim() + ' — CVE не найдены в базе', '', 'ok'));
	else if (!srv.trim()) rows.push(row('Баннер сервера', 'заголовок server не раскрывает версию', '', 'ok'));
	return rows;
}

// ---------------------------------------------------------------- open redirect probe
const REDIRECT_PARAMS = ['url', 'next', 'redirect', 'redirect_to', 'redirect_url', 'return', 'return_to', 'returnUrl', 'goto', 'target', 'destination', 'link', 'redir', 'location', 'continue', 'forward', 'out', 'go'];
const REDIRECT_TARGET = 'https://redirect-probe.invalid/osint-check';
async function openRedirectRows(ctx, domain) {
	const front = await frontPage(ctx, domain);
	const baseUrl = front.chain[front.chain.length - 1].url;
	const found = [];
	await pool(REDIRECT_PARAMS, 6, async (param) => {
		try {
			const u = new URL(baseUrl);
			u.searchParams.set(param, REDIRECT_TARGET);
			const r = await fetchRaw(u.toString(), { limit: 0, timeout: 8000 });
			const loc = r.headers['location'] || '';
			if ((r.status >= 300 && r.status < 400) && loc.includes('redirect-probe.invalid')) found.push(row('Открытый редирект', 'параметр ' + param + ' → ' + loc, u.toString(), 'bad'));
		} catch (e) { /* skip */ }
	});
	// also check common redirect paths
	for (const path of ['/redirect', '/r', '/go', '/out', '/link']) {
		try {
			const u = 'https://' + domain + path + '?url=' + enc(REDIRECT_TARGET);
			const r = await fetchRaw(u, { limit: 0, timeout: 8000 });
			const loc = r.headers['location'] || '';
			if ((r.status >= 300 && r.status < 400) && loc.includes('redirect-probe.invalid')) found.push(row('Открытый редирект', path + '?url=<внешний адрес>', u, 'bad'));
		} catch (e) { /* skip */ }
	}
	if (!found.length) return [row('Открытый редирект', 'в проверенных параметрах не обнаружен', '', 'ok')];
	return found;
}

// ---------------------------------------------------------------- host header injection
async function hostHeaderRows(ctx, domain) {
	const probe = 'evil-' + Math.random().toString(36).slice(2) + '.invalid';
	const rows = [];
	try {
		const r = await fetchRaw('https://' + domain + '/', { limit: 131072, timeout: 10000, headers: { Host: probe } });
		const loc = r.headers['location'] || '';
		if (loc.includes(probe)) rows.push(row('Host Header Injection', 'сайт перенаправляет на подставной Host: ' + loc, '', 'bad'));
		else if (r.body.includes(probe)) rows.push(row('Host Header Injection', 'подставной хост отразился в теле ответа', '', 'warn'));
		else rows.push(row('Host Header Injection', 'подставной Host в ответе не отразился', '', 'ok'));
	} catch (e) { rows.push(row('Host Header Injection', 'проверка не удалась: ' + e.message)); }
	// X-Forwarded-Host
	try {
		const r2 = await fetchRaw('https://' + domain + '/', { limit: 131072, timeout: 10000, headers: { 'X-Forwarded-Host': probe } });
		if (r2.body.includes(probe)) rows.push(row('X-Forwarded-Host Injection', 'подставной хост отразился в теле ответа', '', 'warn'));
	} catch (e) { /* skip */ }
	return rows;
}
