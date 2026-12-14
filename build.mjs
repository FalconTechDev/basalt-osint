// main.js is what Basalt loads: the files of src/ joined in this order, sharing one scope
import fs from 'fs';
const parts = ['base', 'net', 'domain', 'site', 'kali', 'other', 'chain', 'catalog', 'save', 'people', 'import', 'ui', 'visual', 'trace', 'casework', 'memory', 'view', 'api', 'plugin'];
const head = `'use strict';
// OSINT for Basalt. Built from src/ by build.mjs: edit the sources, not this file.
// A request goes out only after a button is pressed, and each result names where it went.
const { Plugin, ItemView, Modal, Menu, Notice, requestUrl, setIcon } = require('obsidian');

const VIEW = 'basalt-osint';
`;
fs.writeFileSync('main.js', head + '\n' + parts.map((p) => fs.readFileSync(`src/${p}.js`, 'utf8').replace(/\r\n/g, '\n').trimEnd()).join('\n\n') + '\n');
console.log('main.js');
