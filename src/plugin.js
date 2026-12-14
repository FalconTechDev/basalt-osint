// ---------------------------------------------------------------- the extension
class OsintPlugin extends Plugin {
	async onload() {
		const saved = (await this.loadData()) || {};
		this.data = { keys: Object.assign({}, saved.keys), last: saved.last || null, images: saved.images !== false, history: saved.history !== false, quick: !!saved.quick };
		this.memory = new Memory(this);
		await this.memory.load();
		this.register(() => { if (this.memory.timer) this.memory.flush().catch(() => {}); });
		Object.assign(KEYS, this.data.keys);
		this.registerView(VIEW, (leaf) => new OsintView(leaf, this));
		registerApi(this);
		// "check in OSINT" on a selected board card that holds something to look up
		if (window.__bsBoardActions) this.register(window.__bsBoardActions.register(VIEW, {
			id: 'check', title: 'Проверить в OSINT', icon: 'lucide-radar',
			when: (texts) => texts.length <= 20 && targetsIn(texts.join('\n')).length > 0,
			run: (at) => this.checkCard(at),
			// the right-click menu names everything found in the selected cards
			menu: (texts) => this.cardMenu(texts),
		}));
		this.addRibbonIcon('lucide-radar', 'OSINT', () => this.open());
		this.addCommand({ id: 'open', name: 'Открыть', callback: () => this.open() });
		this.addCommand({ id: 'selection', name: 'Проверить выделенный текст', editorCallback: (editor) => this.check(editor.getSelection()) });
		// right click on a selected address in a note
		this.registerEvent(this.app.workspace.on('editor-menu', (menu, editor) => {
			const text = editor.getSelection().trim();
			if (!text || text.length > 200 || /\n/.test(text)) return;
			menu.addItem((i) => i.setTitle('Проверить в OSINT').setIcon('lucide-radar').onClick(() => this.check(text)));
		}));
	}

	// the button "Настройки" next to the extension opens this
	openSettings() { new KeysModal(this).open(); }

	async saveKeys(values) {
		this.data.keys = {};
		for (const [id] of KEY_FIELDS) { delete KEYS[id]; if (values[id]) this.data.keys[id] = values[id]; }
		Object.assign(KEYS, this.data.keys);
		await this.saveData(this.data);
	}

	// where and how the last result was saved
	async remember(d) {
		this.data.last = { to: d.to, folder: d.folder, target: d.target, single: d.single, attach: d.attach, open: d.open };
		await this.saveData(this.data);
	}

	async open() {
		let leaf = this.app.workspace.getLeavesOfType(VIEW)[0];
		if (!leaf) { leaf = this.app.workspace.getLeaf('tab'); await leaf.setViewState({ type: VIEW, active: true }); }
		await this.app.workspace.revealLeaf(leaf);
		return leaf.view;
	}

	// one address in the card is looked up at once, several are offered in a menu
	checkCard({ path, ids, texts, event }) {
		const found = targetsIn(texts.join('\n'));
		const go = (value) => this.check(value, ids.length === 1 ? { path, id: ids[0] } : null);
		if (found.length === 1) { go(found[0].value); return; }
		const menu = new Menu();
		for (const t of found) menu.addItem((i) => i.setTitle(KINDS[t.type].label + ': ' + short(t.value)).setIcon(KINDS[t.type].icon).onClick(() => go(t.value)));
		menu.showAtMouseEvent(event);
	}

	cardMenu(texts) {
		const found = texts.length <= 20 ? targetsIn(texts.join('\n')) : [];
		const from = ({ path, ids }) => (ids.length === 1 ? { path, id: ids[0] } : null);
		const items = found.slice(0, 8).map((t) => ({ title: 'OSINT · ' + KINDS[t.type].label + ': ' + short(t.value), icon: KINDS[t.type].icon, run: (at) => this.check(t.value, from(at)) }));
		if (found.length > 1) {
			const some = found.slice(0, 6);
			items.push({ title: 'OSINT · проверить всё найденное (' + some.length + ')', icon: 'lucide-radar', run: (at) => this.checkAll(some, from(at)) });
			items.push({ title: 'OSINT · всё сразу на эту доску', icon: 'lucide-layout-dashboard', run: (at) => this.checkToBoard(some, at) });
		} else if (found.length === 1) items.push({ title: 'OSINT · результат сразу на эту доску', icon: 'lucide-layout-dashboard', run: (at) => this.checkToBoard(found, at) });
		return items;
	}

	async checkAll(found, origin) {
		const view = await this.open();
		for (const t of found) { view.origin = origin; view.lookup(t.value, null); }
	}

	// without opening anything: each address is looked up and its block is tied to the card it was found in
	async checkToBoard(found, { path, ids }) {
		let done = 0;
		for (const t of found) {
			const wait = new Notice('OSINT: проверяю ' + short(t.value) + ' (' + (done + 1) + ' из ' + found.length + ')…', 0);
			try {
				const { type, value: v } = detect(t.value), context = { keys: this.data.keys };
				const sections = await pool(chosenChecks(type, v, {}), 6, async (c) => {
					try { return { title: c.title, source: c.source, rows: await c.run(v, context), error: '' }; } catch (e) { return { title: c.title, source: c.source, rows: [], error: e.message || String(e) }; }
				});
				const picture = this.data.images === false ? '' : sections.map((s) => pictureOf(s.rows)).find(Boolean) || '';
				await deliver(this.app, { to: 'board', target: path, attachTo: ids.length === 1 ? ids[0] : null, open: true, folder: '', single: false }, { subject: v, kind: KINDS[type].label, sections, picture });
				done++;
			} catch (e) { new Notice('OSINT: ' + short(t.value) + ' — ' + e.message, 6000); }
			wait.hide();
		}
		if (done) new Notice('OSINT: добавлено на доску: ' + done, 4000);
	}

	// the text is put into the search line and looked up
	async check(text, origin) {
		const s = String(text || '').trim();
		if (!s) { new Notice('Сначала выделите то, что нужно проверить'); return; }
		const view = await this.open();
		if (view && view.lookup) { view.origin = origin || null; view.lookup(s); }
	}
}

module.exports = OsintPlugin;
module.exports.core = { detect, coinOf, isLocalIp, reverseName, rdapRows, under, subdomains, queries, exif, report, boardCards, checkSite, SITES, CHECKS, mailVerdict, protection, certRows, secretsIn, ownScripts, listing, phoneRows, keyRows, isDisposable, folderPath, fileName, fetchRaw, PATHS, safeLink, MoneyTrail, flowsOf, assetsOf, chainRows, trailLayout, trailCards, utxoLedger, tonLedger, safeImage, targetsIn, ownerOf, telegramPage, walletNames, chosenChecks, checkList, checksFor, tonFriendly, units, tally, utxoFlows, tonMoves, nftRows, giftPage, giftSlug, graphCards, addressKey, briefRows, flowRows, hourRows, safetyRows, compareRows, investigationCards, complaint, lookalikesOf, nameWalk, nameRows, nameCards, liveNames, packRows, unpackRows, Memory, isService, depositOf, withoutDust, sherlockToData, expandRoles, identifiersOf, organise, peopleCards, cleanRows, lookalikes, servicesIn, keyFor, KEYS, BY_HAND };
