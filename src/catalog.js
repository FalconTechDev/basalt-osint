// ---------------------------------------------------------------- what runs for what
// groups: 'passive' runs on "Найти" and never touches the checked site; 'visit' opens the site like a browser would;
// 'audit' looks for weak spots and starts only after the owner's permission is confirmed.
const check = (id, title, source, run, draw) => ({ id, title, source, run, draw });
const CHECKS = {
	domain: [
		check('dns', 'DNS', 'dns.google', (v) => dnsRows(v)),
		check('rdap', 'Регистрация', 'rdap.org', (v) => rdap('domain', v)),
		check('mail', 'Защита почты', 'dns.google', (v) => mailRows(v)),
		check('dnssec', 'DNSSEC и CAA', 'dns.google', (v) => dnssecRows(v)),
		check('host', 'Серверы и порты', 'dns.google, Shodan InternetDB', (v) => hostRows(v)),
		check('subs', 'Поддомены', 'crt.sh, CertSpotter, HackerTarget', (v) => subdomainRows(v), 'names'),
		check('dnsbrute', 'DNS-перебор', DNS_BRUTE_NAMES.length + ' частых имён', (v) => dnsBruteRows(v), 'names'),
		check('wayback', 'Веб-архив', 'archive.org', (v) => waybackRows(v)),
		check('services', 'Подключённые сервисы', 'TXT-записи, dns.google', (v) => serviceRows(v)),
		check('standing', 'Рейтинг и HTTPS', 'tranco-list.eu, hstspreload.org', (v) => standingRows(v)),
		check('neighbours', 'Соседи по серверу', 'api.hackertarget.com', (v) => domainNeighbourRows(v), 'names'),
		check('lookalike', 'Похожие домены', 'DNS-проверка похожих имён, dns.google', (v) => lookalikeRows(v), 'checks'),
		check('urlscan', 'Снимки сайта', 'urlscan.io', (v) => urlscanRows(v)),
		check('threat', 'Угрозы', 'URLhaus и встроенный список', async (v, ctx) => (ctx.keys.urlhaus ? await urlhausRows(v, ctx.keys.urlhaus) : [row('URLhaus', 'нужен бесплатный ключ: добавьте его в настройках расширения (кнопка с шестерёнкой)', 'https://auth.abuse.ch/')]).concat([disposableRow(v)])),
	],
	visit: [
		check('answer', 'Ответ сайта', 'запрос к самому сайту', (v, ctx) => answerRows(ctx, v)),
		check('protect', 'Защитные заголовки', 'главная страница сайта', (v, ctx) => protectionRows(ctx, v), 'checks'),
		check('tls', 'TLS-сертификат', 'соединение с сайтом', (v, ctx) => tlsRows(ctx, v)),
		check('files', 'Открытые описания', 'security.txt, robots.txt, sitemap', (v, ctx) => publicFileRows(ctx, v)),
		check('waf', 'WAF и CDN', 'заголовки ответа и пробный запрос', (v, ctx) => wafRows(ctx, v), 'checks'),
		check('crawl', 'Краулер', 'email, телефоны, соцсети и ссылки с главной', (v, ctx) => crawlRows(ctx, v)),
		check('deepcrawl', 'Глубокий краулер', 'до 20 страниц: email, телефоны, формы, соцсети', (v, ctx) => deepCrawlRows(ctx, v)),
		check('cvebanner', 'CVE по баннеру', 'сервер и X-Powered-By → известные CVE', (v, ctx) => cveBannerRows(ctx, v), 'checks'),
		check('jsendpoints', 'Эндпоинты в JS', 'API-пути и внутренние адреса в скриптах', (v, ctx) => jsEndpointsRows(ctx, v)),
	],
	audit: [
		check('paths', 'Открытые служебные файлы', PATHS.length + ' частых путей', (v, ctx) => exposedRows(ctx, v), 'checks'),
		check('keys', 'Ключи в JavaScript', 'скрипты самого сайта', (v, ctx) => scriptKeyRows(ctx, v), 'checks'),
		check('cors', 'CORS', 'запрос с чужим Origin', (v, ctx) => corsRows(ctx, v), 'checks'),
		check('methods', 'Методы сервера', 'запрос OPTIONS', (v, ctx) => methodRows(ctx, v), 'checks'),
		check('takeover', 'Перехват поддоменов', 'CNAME до 80 имён', (v, ctx) => takeoverRows(ctx, v), 'checks'),
		check('dirlist', 'Листинг папок', DIR_PATHS.length + ' частых папок', (v, ctx) => dirListRows(ctx, v), 'checks'),
		check('sqlxss', 'SQL и XSS пробы', 'URL-параметры и формы', (v, ctx) => sqlXssRows(ctx, v), 'checks'),
		check('nuclei', 'Nuclei-шаблоны', NUCLEI.length + ' проверок CVE и мискофигов', (v, ctx) => nucleiRows(ctx, v), 'checks'),
		check('portscan', 'TCP-сканер портов', COMMON_PORTS.length + ' портов через DNS', (v) => portScanRows(v), 'checks'),
		check('openredirect', 'Открытые редиректы', 'URL-параметры и пути', (v, ctx) => openRedirectRows(ctx, v), 'checks'),
		check('hostheader', 'Host Header Injection', 'Host и X-Forwarded-Host', (v, ctx) => hostHeaderRows(ctx, v), 'checks'),
	],
	ip: [
		check('geo', 'Где находится', 'ipwho.is', (v) => geoRows(v)),
		check('ptr', 'Обратная запись', 'dns.google', async (v) => (await dns(reverseName(v), 'PTR')).map((x) => row('PTR', x.replace(/\.$/, '')))),
		check('net', 'Сеть', 'rdap.org', (v) => rdap('ip', v)),
		check('routing', 'Маршрутизация и жалобы', 'stat.ripe.net', (v) => routingRows(v)),
		check('neighbours', 'Сайты на этом адресе', 'api.hackertarget.com', (v) => neighbourRows(v), 'names'),
		check('ports', 'Порты и программы', 'Shodan InternetDB', (v) => internetDbRows(v)),
		check('epss', 'Уязвимости по EPSS', 'InternetDB и first.org', (v) => epssRows(v), 'checks'),
		check('bl', 'Чёрные списки', 'ваш DNS-сервер', (v) => blocklistRows(v), 'checks'),
		check('tor', 'Tor', 'dnsel.torproject.org', (v) => torRows(v)),
	],
	email: [
		check('maildomain', 'Почтовый домен', 'dns.google', (v) => emailDomainRows(v), 'checks'),
		check('breaches', 'Утечки', 'XposedOrNot: туда уходит адрес', (v) => breachRows(v)),
		check('gravatar', 'Gravatar', 'gravatar.com: уходит хэш адреса', (v) => gravatarRows(v), 'people'),
		check('ghmail', 'GitHub', 'поиск GitHub: туда уходит адрес', (v) => githubByEmailRows(v)),
	],
	user: [
		check('accounts', 'Учётные записи', 'открытые API и страницы сайтов', (v) => accountRows(v), 'accounts'),
		check('byhand', 'Проверить вручную', 'открывается в браузере по нажатию', async (v) => byHandRows(v)),
		check('ghuser', 'Профиль GitHub', 'api.github.com', (v) => githubProfileRows(v), 'people'),
		check('keybase', 'Подтверждения Keybase', 'keybase.io', (v) => keybaseRows(v)),
		check('sshkeys', 'SSH-ключи на GitHub', 'github.com', (v) => sshKeyRows(v)),
	],
	phone: [
		check('phone', 'Что говорит сам номер', 'считается на этом компьютере', async (v) => phoneRows(v)),
		check('sherlock', 'Sherlock (локальный бот)', 'localhost:7823 → @Nebosklon_bot', async (v) => sherlockRows(v)),
		check('phonelinks', 'Проверить вручную', 'открывается в браузере по нажатию', async (v) => phoneLinkRows(v)),
	],
	crypto: [],
	tx: [
		check('tx', 'Операция', 'blockstream.info, eth.blockscout.com, tonapi.io, tronscan', (v) => txRows(v)),
	],
	gift: [
		check('gift', 'Подарок Telegram', 'открытая страница t.me', (v, ctx) => giftRows(ctx, v), 'gift'),
		check('giftowner', 'Аккаунты владельца', 't.me и tonapi.io, только открытые данные', (v, ctx) => giftOwnerRows(ctx, v), 'people'),
		check('giftlinks', 'Ещё о подарке', 'открывается в браузере по нажатию', async (v) => giftLinkRows(v)),
	],
	text: [],
};
// the checks of one search; for a wallet they depend on the network its address belongs to
const checksFor = (type, v) => (type === 'crypto' ? walletChecks(coinOf(v)) : CHECKS[type] || []);
