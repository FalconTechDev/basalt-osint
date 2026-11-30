// ---------------------------------------------------------------- addresses
async function geoRows(ip) {
	const j = expect(await get('https://ipwho.is/' + enc(ip)));
	if (j.success === false) throw new Error(String(j.message || 'нет данных'));
	const c = j.connection || {}, rows = [];
	const add = (k, v, l) => { if (v) rows.push(row(k, v, l)); };
	add('Страна', j.country);
	add('Город', [j.city, j.region].filter(Boolean).join(', '));
	add('Провайдер', c.isp);
	add('Организация', c.org);
	add('Автономная система', c.asn && 'AS' + c.asn, c.asn && 'https://bgp.he.net/AS' + Number(c.asn));
	add('Часовой пояс', j.timezone && j.timezone.id);
	if (typeof j.latitude === 'number') add('На карте (примерно)', j.latitude + ', ' + j.longitude, 'https://www.openstreetmap.org/?mlat=' + Number(j.latitude) + '&mlon=' + Number(j.longitude) + '#map=9/' + Number(j.latitude) + '/' + Number(j.longitude));
	return rows;
}

async function internetDb(ip) {
	const r = await get('https://internetdb.shodan.io/' + enc(ip));
	if (r.status === 404) return null;
	return expect(r);
}
const nvd = (id) => 'https://nvd.nist.gov/vuln/detail/' + id.replace(/[^A-Z0-9-]/gi, '');
async function internetDbRows(ip) {
	const j = await internetDb(ip);
	if (!j) return [row('Shodan', 'об этом адресе записей нет')];
	const rows = [];
	if ((j.ports || []).length) rows.push(row('Открытые порты', j.ports.join(', ')));
	for (const h of (j.hostnames || []).slice(0, 20)) rows.push(row('Имя', h));
	if ((j.cpes || []).length) rows.push(row('Программы', j.cpes.join(', ')));
	if ((j.tags || []).length) rows.push(row('Метки', j.tags.join(', ')));
	if ((j.vulns || []).length) rows.push(row('Возможные уязвимости', j.vulns.length + ' (по версиям программ, не проверены)', '', 'warn'));
	return rows;
}
// how likely each of those vulnerabilities is to be used in an attack, the likeliest first
async function epssRows(ip) {
	const j = await internetDb(ip), ids = ((j && j.vulns) || []).filter((v) => /^CVE-\d{4}-\d+$/.test(v)).slice(0, 80);
	if (!ids.length) return [];
	const e = expect(await get('https://api.first.org/data/v1/epss?cve=' + ids.join(',')));
	const score = new Map((e.data || []).map((d) => [d.cve, +d.epss]));
	return ids.sort((a, b) => (score.get(b) || 0) - (score.get(a) || 0)).slice(0, 25).map((id) => { const s = score.get(id); return row(id, s === undefined ? 'оценки EPSS нет' : 'вероятность атаки за 30 дней: ' + (s * 100).toFixed(1) + '%', nvd(id), s >= 0.5 ? 'bad' : s >= 0.05 ? 'warn' : undefined); });
}

const BLOCKLISTS = [['Spamhaus ZEN', 'zen.spamhaus.org'], ['SpamCop', 'bl.spamcop.net'], ['Barracuda', 'b.barracudacentral.org'], ['PSBL', 'psbl.surriel.com']];
// answers in 127.255.0.0/16 mean "your resolver may not ask", which is neither listed nor clean
function listing(answers) {
	if (answers.some((a) => a.startsWith('127.255.'))) return 'refused';
	return answers.some((a) => a.startsWith('127.')) ? 'listed' : 'clean';
}
// the lists refuse big public resolvers, so they are asked through the resolver of this computer
function systemResolve(name) {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error('нет ответа')), 8000);
		node('dns').lookup(name, { family: 4, all: true }, (err, list) => { clearTimeout(timer); if (!err) resolve(list.map((x) => x.address)); else if (err.code === 'ENOTFOUND' || err.code === 'ENODATA') resolve([]); else reject(new Error(err.code)); });
	});
}
async function blocklistRows(ip) {
	if (ip.includes(':')) return [row('Чёрные списки', 'для IPv6 не проверяются')];
	return Promise.all(BLOCKLISTS.map(async ([n, zone]) => {
		try {
			const state = listing(await systemResolve(reverseNibbles(ip) + '.' + zone));
			return state === 'listed' ? row(n, 'адрес в списке', 'https://check.spamhaus.org/results?query=' + enc(ip), 'bad') : state === 'clean' ? row(n, 'не значится', '', 'ok') : row(n, 'список не отвечает вашему DNS-серверу');
		} catch (e) { return row(n, 'неизвестно: ' + e.message); }
	}));
}
async function torRows(ip) {
	if (ip.includes(':')) return [row('Tor', 'для IPv6 не проверяется')];
	const hit = (await dns(reverseNibbles(ip) + '.dnsel.torproject.org', 'A')).includes('127.0.0.2');
	return [row('Tor', hit ? 'это выходной узел Tor' : 'среди выходных узлов Tor не значится', '', hit ? 'warn' : 'ok')];
}

// ---------------------------------------------------------------- email
const hashOf = (algo, s) => node('crypto').createHash(algo).update(s).digest('hex');
async function emailDomainRows(email) {
	const domain = email.split('@')[1];
	const [mx, own, dmarc] = await Promise.all([dns(domain, 'MX'), txt(domain), txt('_dmarc.' + domain)]);
	const hosts = mx.map((m) => m.split(' ').pop()).filter((h) => h !== '.');
	return [row('Приём почты', hosts.length ? 'домен принимает письма' : 'почтовых серверов нет: письма сюда не дойдут', '', hosts.length ? 'ok' : 'bad'), ...hosts.slice(0, 8).map((h) => row('MX', h)), disposableRow(domain), ...mailVerdict(own, dmarc)];
}
// the service answers with the names of leaks only: no passwords, nothing from inside them
async function breachRows(email) {
	const r = await get('https://api.xposedornot.com/v1/check-email/' + enc(email));
	if (r.status === 404 || (r.json && r.json.Error)) return [row('Утечки', 'в базе XposedOrNot адрес не найден', '', 'ok')];
	const names = ((expect(r).breaches || [])[0] || []).map(String);
	return [row('Утечки', names.length ? 'адрес встречается в известных утечках: ' + names.length + '. Смените пароли там и включите вход в два шага' : 'не найден', '', names.length ? 'bad' : 'ok'), ...names.map((n) => row('Сервис', n))];
}
async function gravatarRows(email) {
	const hash = hashOf('sha256', email.trim().toLowerCase());
	const r = await get('https://api.gravatar.com/v3/profiles/' + hash);
	if (r.status === 404) return [];
	const j = expect(r), rows = [];
	const add = (k, v) => { if (v) rows.push(row(k, v)); };
	rows.push(dress(row('Профиль', j.display_name || 'есть', j.profile_url), { avatar: j.avatar_url || '', title: j.display_name || 'Gravatar' }));
	add('Описание', j.description); add('Место', j.location); add('Компания', j.company); add('Должность', j.job_title);
	for (const a of j.verified_accounts || []) rows.push(row(a.service_label || 'Аккаунт', a.url, a.url));
	return rows;
}
async function githubByEmailRows(email) {
	const j = expect(await get('https://api.github.com/search/users?q=' + enc(email + ' in:email')));
	// the search is by words, so a long list means the words matched, not the address
	return j.total_count > 5 ? [row('GitHub', 'поиск вернул слишком много совпадений (' + j.total_count + '), это не про один адрес')] : (j.items || []).map((u) => row('Возможное совпадение', u.login, u.html_url));
}

// ---------------------------------------------------------------- phone: what the number itself says; nothing is sent anywhere
const DIAL = { 1: 'США или Канада', 7: 'Россия или Казахстан', 20: 'Египет', 30: 'Греция', 31: 'Нидерланды', 32: 'Бельгия', 33: 'Франция', 34: 'Испания', 39: 'Италия', 41: 'Швейцария', 43: 'Австрия', 44: 'Великобритания', 45: 'Дания', 46: 'Швеция', 47: 'Норвегия', 48: 'Польша', 49: 'Германия', 52: 'Мексика', 54: 'Аргентина', 55: 'Бразилия', 60: 'Малайзия', 61: 'Австралия', 62: 'Индонезия', 63: 'Филиппины', 64: 'Новая Зеландия', 65: 'Сингапур', 66: 'Таиланд', 81: 'Япония', 82: 'Южная Корея', 84: 'Вьетнам', 86: 'Китай', 90: 'Турция', 91: 'Индия', 92: 'Пакистан', 98: 'Иран', 351: 'Португалия', 353: 'Ирландия', 358: 'Финляндия', 359: 'Болгария', 370: 'Литва', 371: 'Латвия', 372: 'Эстония', 373: 'Молдова', 374: 'Армения', 375: 'Беларусь', 380: 'Украина', 381: 'Сербия', 420: 'Чехия', 421: 'Словакия', 852: 'Гонконг', 966: 'Саудовская Аравия', 971: 'ОАЭ', 972: 'Израиль', 992: 'Таджикистан', 993: 'Туркменистан', 994: 'Азербайджан', 995: 'Грузия', 996: 'Киргизия', 998: 'Узбекистан' };
// only countries that keep a single time zone: for the rest the number does not say which one
const ONE_ZONE = { 20: 'Africa/Cairo', 30: 'Europe/Athens', 31: 'Europe/Amsterdam', 32: 'Europe/Brussels', 33: 'Europe/Paris', 39: 'Europe/Rome', 41: 'Europe/Zurich', 43: 'Europe/Vienna', 44: 'Europe/London', 45: 'Europe/Copenhagen', 46: 'Europe/Stockholm', 47: 'Europe/Oslo', 48: 'Europe/Warsaw', 49: 'Europe/Berlin', 65: 'Asia/Singapore', 66: 'Asia/Bangkok', 81: 'Asia/Tokyo', 82: 'Asia/Seoul', 84: 'Asia/Ho_Chi_Minh', 86: 'Asia/Shanghai', 90: 'Europe/Istanbul', 91: 'Asia/Kolkata', 98: 'Asia/Tehran', 353: 'Europe/Dublin', 358: 'Europe/Helsinki', 359: 'Europe/Sofia', 370: 'Europe/Vilnius', 371: 'Europe/Riga', 372: 'Europe/Tallinn', 374: 'Asia/Yerevan', 375: 'Europe/Minsk', 380: 'Europe/Kyiv', 420: 'Europe/Prague', 852: 'Asia/Hong_Kong', 971: 'Asia/Dubai', 972: 'Asia/Jerusalem', 994: 'Asia/Baku', 995: 'Asia/Tbilisi', 996: 'Asia/Bishkek', 998: 'Asia/Tashkent' };
function phoneRows(number, now) {
	const d = number.replace(/\D/g, '');
	const prefix = [3, 2, 1].map((n) => d.slice(0, n)).find((p) => DIAL[p]);
	let country = prefix ? DIAL[prefix] : 'код страны не распознан', kind = '';
	if (prefix === '7') {
		country = /^7[67]/.test(d) ? 'Казахстан' : 'Россия';
		kind = /^79/.test(d) ? 'мобильный' : /^7800/.test(d) ? 'бесплатный 8-800' : /^7[348]/.test(d) ? 'городской' : '';
	}
	const rows = [row('Номер', '+' + d), row('Страна по коду', country)];
	if (kind) rows.push(row('Тип по коду', kind));
	if (ONE_ZONE[prefix]) rows.push(row('Время там сейчас', new Intl.DateTimeFormat('ru-RU', { timeZone: ONE_ZONE[prefix], hour: '2-digit', minute: '2-digit', weekday: 'short' }).format(now || new Date())));
	else if (prefix === '7' || prefix === '1') rows.push(row('Время там сейчас', 'в стране несколько часовых поясов, по номеру не определить'));
	rows.push(row('Оператор', 'по номеру надёжно не определяется: номера переносят между операторами'));
	return rows;
}
const phoneLinkRows = (number) => {
	const d = number.replace(/\D/g, '');
	return [row('Отзывы о номере', 'neberitrubku.ru', 'https://www.neberitrubku.ru/nomer/' + d), row('WhatsApp', 'открыть чат (есть ли там аккаунт, заранее неизвестно)', 'https://wa.me/' + d), row('Поиск', 'номер в кавычках', 'https://yandex.ru/search/?text=' + enc('"+' + d + '"'))];
};

// ---------------------------------------------------------------- user names: services that say plainly "yes" or "no"
const byStatus = (r) => (r.status === 200 ? true : r.status === 404 ? false : null);
const byList = (r) => (r.status === 200 && Array.isArray(r.json) ? r.json.length > 0 : null);
const SITES = [
	{ n: 'GitHub', api: (u) => 'https://api.github.com/users/' + enc(u), page: (u) => 'https://github.com/' + enc(u), has: byStatus },
	{ n: 'GitLab', api: (u) => 'https://gitlab.com/api/v4/users?username=' + enc(u), page: (u) => 'https://gitlab.com/' + enc(u), has: byList },
	{ n: 'Codeberg', api: (u) => 'https://codeberg.org/api/v1/users/' + enc(u), page: (u) => 'https://codeberg.org/' + enc(u), has: byStatus },
	{ n: 'Docker Hub', api: (u) => 'https://hub.docker.com/v2/users/' + enc(u.toLowerCase()) + '/', page: (u) => 'https://hub.docker.com/u/' + enc(u), has: byStatus },
	{ n: 'DEV', api: (u) => 'https://dev.to/api/users/by_username?url=' + enc(u), page: (u) => 'https://dev.to/' + enc(u), has: byStatus },
	{ n: 'Hacker News', api: (u) => 'https://hacker-news.firebaseio.com/v0/user/' + enc(u) + '.json', page: (u) => 'https://news.ycombinator.com/user?id=' + enc(u), has: (r) => (r.status === 200 ? r.json !== null : null) },
	{ n: 'Codeforces', api: (u) => 'https://codeforces.com/api/user.info?handles=' + enc(u), page: (u) => 'https://codeforces.com/profile/' + enc(u), has: (r) => (r.json && r.json.status === 'OK' ? true : r.json && /not found/i.test(r.json.comment || '') ? false : null) },
	{ n: 'Lichess', api: (u) => 'https://lichess.org/api/user/' + enc(u), page: (u) => 'https://lichess.org/@/' + enc(u), has: byStatus },
	{ n: 'Chess.com', api: (u) => 'https://api.chess.com/pub/player/' + enc(u.toLowerCase()), page: (u) => 'https://www.chess.com/member/' + enc(u), has: byStatus },
	{ n: 'Keybase', api: (u) => 'https://keybase.io/_/api/1.0/user/lookup.json?usernames=' + enc(u) + '&fields=basics', page: (u) => 'https://keybase.io/' + enc(u), has: (r) => (r.json && r.json.status && r.json.status.code === 0 ? !!(r.json.them && r.json.them[0]) : null) },
	{ n: 'Steam', api: (u) => 'https://steamcommunity.com/id/' + enc(u) + '?xml=1', page: (u) => 'https://steamcommunity.com/id/' + enc(u), has: (r) => (r.status !== 200 ? null : /<steamID64>\d+/.test(r.text) ? true : /could not be found/i.test(r.text) ? false : null) },
	{ n: 'Bluesky', api: (u) => 'https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=' + enc(u.includes('.') ? u : u + '.bsky.social'), page: (u) => 'https://bsky.app/profile/' + enc(u.includes('.') ? u : u + '.bsky.social'), has: (r) => (r.status === 200 ? true : r.status === 400 && r.json && /not found/i.test(r.json.message || '') ? false : null) },
	// a Telegram name with a public page shows its title and name; an unused one shows only an offer to write to it
	{ n: 'Telegram', api: (u) => 'https://t.me/' + enc(u), page: (u) => 'https://t.me/' + enc(u), has: (r) => (r.status === 200 && /class="tgme_page_title"/.test(r.text) ? true : null) },
	{ n: 'Reddit', api: (u) => 'https://www.reddit.com/user/' + enc(u) + '/about.json', page: (u) => 'https://www.reddit.com/user/' + enc(u), has: (r) => (r.status === 404 ? false : r.status === 200 && r.json && r.json.data ? true : null) },
	// each of these told a real account from a made-up one when it was added
	...[
		['RubyGems', 'https://rubygems.org/api/v1/profiles/{}.json', 'https://rubygems.org/profiles/{}'], ['crates.io', 'https://crates.io/api/v1/users/{}', 'https://crates.io/users/{}'], ['Hugging Face', 'https://huggingface.co/api/users/{}/overview', 'https://huggingface.co/{}'],
		['SourceForge', 'https://sourceforge.net/rest/u/{}/profile', 'https://sourceforge.net/u/{}/profile/'], ['Bitbucket', 'https://api.bitbucket.org/2.0/workspaces/{}', 'https://bitbucket.org/{}/'], ['Gitea', 'https://gitea.com/api/v1/users/{}', 'https://gitea.com/{}'],
		['WordPress.org', 'https://profiles.wordpress.org/{}/'], ['Codewars', 'https://www.codewars.com/api/v1/users/{}', 'https://www.codewars.com/users/{}'], ['Exercism', 'https://exercism.org/profiles/{}'], ['HackerRank', 'https://www.hackerrank.com/rest/contests/master/hackers/{}/profile', 'https://www.hackerrank.com/profile/{}'], ['AtCoder', 'https://atcoder.jp/users/{}'], ['HackerOne', 'https://hackerone.com/{}'],
		['Habr', 'https://habr.com/ru/users/{}/'], ['Pikabu', 'https://pikabu.ru/@{}'], ['OK.ru', 'https://ok.ru/{}'], ['Boosty', 'https://api.boosty.to/v1/blog/{}', 'https://boosty.to/{}'], ['Mastodon.social', 'https://mastodon.social/api/v1/accounts/lookup?acct={}', 'https://mastodon.social/@{}'], ['Matrix.org', 'https://matrix.org/_matrix/client/v3/profile/%40{}%3Amatrix.org', 'https://matrix.to/#/@{}:matrix.org'],
		['Bandcamp', 'https://bandcamp.com/{}'], ['Mixcloud', 'https://api.mixcloud.com/{}/', 'https://www.mixcloud.com/{}/'], ['Vimeo', 'https://vimeo.com/{}'], ['Dailymotion', 'https://api.dailymotion.com/user/{}', 'https://www.dailymotion.com/{}'], ['Flickr', 'https://www.flickr.com/people/{}/'], ['Dribbble', 'https://dribbble.com/{}'], ['Disqus', 'https://disqus.com/by/{}/'],
		['Minecraft', 'https://api.mojang.com/users/profiles/minecraft/{}', 'https://namemc.com/profile/{}'], ['osu!', 'https://osu.ppy.sh/users/{}'], ['Speedrun.com', 'https://www.speedrun.com/api/v1/users/{}', 'https://www.speedrun.com/users/{}'],
	].map(([n, api, page]) => ({ n, api: (u) => api.replace('{}', enc(u)), page: (u) => (page || api).replace('{}', enc(u)), has: byStatus })),
	// the name is part of the address of these: a name with a dot or an underscore cannot exist there
	...[['LiveJournal', 'https://{}.livejournal.com/'], ['Substack', 'https://{}.substack.com/feed', 'https://{}.substack.com/'], ['itch.io', 'https://{}.itch.io/'], ['Gumroad', 'https://{}.gumroad.com/']]
		.map(([n, api, page]) => ({ n, host: true, api: (u) => api.replace('{}', u.toLowerCase()), page: (u) => (page || api).replace('{}', u.toLowerCase()), has: byStatus })),
	{ n: 'Duolingo', api: (u) => 'https://www.duolingo.com/2017-06-30/users?username=' + enc(u), page: (u) => 'https://www.duolingo.com/profile/' + enc(u), has: (r) => (r.status === 200 && r.json && Array.isArray(r.json.users) ? r.json.users.length > 0 : null) },
	{ n: 'LeetCode', api: (u) => 'https://leetcode.com/graphql?query=' + enc('{matchedUser(username:' + JSON.stringify(u) + '){username}}'), page: (u) => 'https://leetcode.com/u/' + enc(u) + '/', has: (r) => (r.status === 200 && r.json && r.json.data ? !!r.json.data.matchedUser : null) },
	...['en', 'ru'].map((lang) => ({ n: lang === 'en' ? 'Wikipedia' : 'Википедия', api: (u) => 'https://' + lang + '.wikipedia.org/w/api.php?action=query&list=users&format=json&ususers=' + enc(u), page: (u) => 'https://' + lang + '.wikipedia.org/wiki/User:' + enc(u), has: (r) => { const x = r.status === 200 && r.json && r.json.query && r.json.query.users && r.json.query.users[0]; return x ? !('missing' in x) && !('invalid' in x) : null; } })),
];
// sites that do not tell a script whether an account exists: only a link to look with one's own eyes
const BY_HAND = [['Instagram', 'https://www.instagram.com/{}/'], ['X (Twitter)', 'https://x.com/{}'], ['TikTok', 'https://www.tiktok.com/@{}'], ['VK', 'https://vk.com/{}'], ['YouTube', 'https://www.youtube.com/@{}'], ['Facebook', 'https://www.facebook.com/{}'], ['Twitch', 'https://www.twitch.tv/{}'], ['Pinterest', 'https://www.pinterest.com/{}/'], ['Tumblr', 'https://{}.tumblr.com/'], ['Medium', 'https://medium.com/@{}'], ['SoundCloud', 'https://soundcloud.com/{}'], ['Last.fm', 'https://www.last.fm/user/{}'], ['Patreon', 'https://www.patreon.com/{}'], ['Linktree', 'https://linktr.ee/{}'], ['Kaggle', 'https://www.kaggle.com/{}'], ['Behance', 'https://www.behance.net/{}'], ['DeviantArt', 'https://www.deviantart.com/{}'], ['PyPI', 'https://pypi.org/user/{}/'], ['npm', 'https://www.npmjs.com/~{}'], ['Replit', 'https://replit.com/@{}'], ['Roblox (поиск)', 'https://www.roblox.com/search/users?keyword={}'], ['Fragment (имя @)', 'https://fragment.com/username/{}']];
const byHandRows = (u) => BY_HAND.map(([n, page]) => row(n, 'открыть и посмотреть', page.replace('{}', enc(u))));
async function checkSite(site, user) {
	if (site.host && !/^[a-z0-9][a-z0-9-]{0,61}$/i.test(user)) return { site: site.n, state: 'no', note: '', url: site.page(user) };

	try {
		const r = await get(site.api(user)), has = site.has(r);
		return { site: site.n, state: has === true ? 'yes' : has === false ? 'no' : 'unknown', note: has === null ? 'ответ ' + r.status : '', url: site.page(user) };
	} catch (e) { return { site: site.n, state: 'unknown', note: e.message, url: site.page(user) }; }
}
const accountRows = async (user) => (await pool(SITES, 8, (s) => checkSite(s, user))).map((r) => row(r.site, STATE[r.state] + (r.note ? ' (' + r.note + ')' : ''), r.url));

async function githubProfileRows(user) {
	const r = await get('https://api.github.com/users/' + enc(user));
	if (r.status === 404) return [];
	const j = expect(r), rows = [];
	const add = (k, v, l) => { if (v || v === 0) rows.push(row(k, v, l)); };
	rows.push(dress(row('Аккаунт', j.login || user, 'https://github.com/' + enc(j.login || user)), { avatar: j.avatar_url || '', title: j.name || j.login || user, about: j.bio || '' }));
	add('Имя', j.name); add('Тип', j.type === 'Organization' ? 'организация' : 'пользователь'); add('О себе', j.bio); add('Компания', j.company); add('Место', j.location);
	add('Сайт', j.blog, /^https:\/\//.test(j.blog || '') ? j.blog : ''); add('Репозиториев', j.public_repos); add('Подписчиков', j.followers); add('Создан', String(j.created_at || '').slice(0, 10));
	return rows;
}
async function keybaseRows(user) {
	const j = expect(await get('https://keybase.io/_/api/1.0/user/lookup.json?usernames=' + enc(user) + '&fields=basics,proofs_summary'));
	const them = j.them && j.them[0];
	if (!them) return [];
	return ((them.proofs_summary && them.proofs_summary.all) || []).map((p) => row(p.proof_type, p.nametag, p.service_url));
}
// the public keys GitHub shows for an account, as the fingerprints that identify them
function keyRows(text) {
	return text.split('\n').map((l) => l.trim().split(/\s+/)).filter((p) => p.length >= 2 && /^(ssh|ecdsa|sk)-/.test(p[0])).map((p) => row(p[0], 'SHA256:' + node('crypto').createHash('sha256').update(Buffer.from(p[1], 'base64')).digest('base64').replace(/=+$/, '')));
}
async function sshKeyRows(user) {
	const r = await get('https://github.com/' + enc(user) + '.keys', { Accept: 'text/plain' });
	if (r.status === 404) return [];
	if (r.status !== 200) throw badAnswer(r.status);
	return keyRows(r.text);
}

// ---------------------------------------------------------------- wallets
const EXPLORER = { TON: 'https://tonviewer.com/', Bitcoin: 'https://blockstream.info/address/', 'Ethereum и совместимые сети': 'https://etherscan.io/address/', Tron: 'https://tronscan.org/#/address/', Litecoin: 'https://litecoinspace.org/address/', Solana: 'https://solscan.io/account/' };
const walletRows = (a) => { const coin = coinOf(a); return [row('Сеть по виду адреса', coin), row('Обозреватель блоков', 'открыть адрес', EXPLORER[coin] + enc(a))]; };
