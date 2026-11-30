// ---------------------------------------------------------------- the extension
class OsintPlugin extends Plugin {
	async onload() {
		const saved = (await this.loadData()) || {};
		this.data = { keys: Object.assign({}, saved.keys), last: saved.last || null };
		Object.assign(KEYS, this.data.keys);
		this.registerView(VIEW, (leaf) => new OsintView(leaf, this));
		registerApi(this);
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

	// only where and how the last result was saved: never what was searched for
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

	// the text is put into the search line and looked up
	async check(text) {
		const s = String(text || '').trim();
		if (!s) { new Notice('Сначала выделите то, что нужно проверить'); return; }
		const view = await this.open();
		if (view && view.lookup) view.lookup(s);
	}
}

module.exports = OsintPlugin;
module.exports.core = { detect, coinOf, isLocalIp, reverseName, rdapRows, under, subdomains, queries, exif, report, boardCards, checkSite, SITES, CHECKS, mailVerdict, protection, certRows, secretsIn, ownScripts, listing, phoneRows, keyRows, isDisposable, folderPath, fileName, fetchRaw, PATHS, safeLink, ownerOf, telegramPage, walletNames, chosenChecks, checkList, checksFor, tonFriendly, units, tally, utxoFlows, tonMoves, nftRows, giftPage, giftSlug, graphCards, lookalikes, servicesIn, keyFor, KEYS, BY_HAND };
