// ---------------------------------------------------------------- for scripts: routes of Basalt's local API
const apiFail = (status, message) => Object.assign(new Error(message), { status });
const plainSections = (list) => list.map((s) => ({ title: s.title, source: s.source, error: s.error || undefined, rows: s.rows.map(([name, value, link, level]) => ({ name, value, link, level })) }));
const checkList = () => [
	...Object.keys(CHECKS).flatMap((k) => CHECKS[k].map((c) => ({ kind: k === 'visit' || k === 'audit' ? 'domain' : k, group: k === 'visit' || k === 'audit' ? k : 'default', id: c.id, title: c.title, source: c.source }))),
	...allWalletChecks().flatMap(([coin, list]) => list.map((c) => ({ kind: 'crypto', group: coin, id: c.id, title: c.title, source: c.source }))),
];

// the same rules as in the tab: the site is visited only when asked, and the audit needs the permission named for this very domain
function chosenChecks(kind, v, ask) {
	if (ask.audit && kind !== 'domain') throw apiFail(400, 'аудит бывает только у сайта');
	if (ask.audit && String(ask.permission || '').toLowerCase() !== v) throw apiFail(403, 'аудит только своего сайта или с разрешения владельца: передайте permission: "' + v + '"');
	let list = [...checksFor(kind, v)];
	if (kind === 'domain' && ask.visit) list = list.concat(CHECKS.visit);
	if (ask.audit) list = list.concat(CHECKS.audit);
	if (ask.only) {
		const want = new Set([].concat(ask.only).map(String)), unknown = [...want].filter((id) => !list.some((c) => c.id === id));
		if (unknown.length) throw apiFail(400, 'нет такого раздела для этого запроса: ' + unknown.join(', '));
		list = list.filter((c) => want.has(c.id));
	}
	return list;
}

async function apiSearch(plugin, ask) {
	const { type, value } = detect(ask && ask.query);
	if (type === 'empty') throw apiFail(400, 'query is required');
	if (type === 'ip' && isLocalIp(value)) throw apiFail(400, 'это адрес локальной сети, он никуда не отправляется');
	const ctx = { keys: plugin.data.keys };
	const sections = await pool(chosenChecks(type, value, ask), 6, async (c) => {
		try { return { title: c.title, source: c.source, rows: await c.run(value, ctx), error: '' }; } catch (e) { return { title: c.title, source: c.source, rows: [], error: e.message || String(e) }; }
	});
	const out = { query: value, kind: KINDS[type].label, sections: plainSections(sections) };
	if (ask.save) {
		const d = ask.save;
		if (d.to !== 'note' && d.to !== 'board') throw apiFail(400, 'save.to is note or board');
		const dest = { to: d.to, folder: d.folder === undefined ? 'OSINT' : String(d.folder), target: String(d.target || ''), name: String(d.name || ''), single: !!d.single, attach: false, open: !!d.open };
		if (dest.target && (!(dest.to === 'board' ? /\.board$/i : /\.md$/i).test(dest.target) || folderPath(dest.target) !== dest.target)) throw apiFail(400, 'save.target is a note or a board inside the vault');
		out.saved = await deliver(plugin.app, dest, { subject: value, kind: KINDS[type].label, sections });
	}
	return out;
}

function registerApi(plugin) {
	const api = window.__bsExtApi;
	if (!api) return;
	plugin.register(api.register(VIEW, 'checks', { description: 'OSINT: what can be looked up', run: () => checkList() }));
	plugin.register(api.register(VIEW, 'search', { description: 'OSINT: look up {query, visit, audit, permission, only, save}', run: (body) => apiSearch(plugin, body) }));
}
