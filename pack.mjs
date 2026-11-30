// builds dist/basalt-osint-<version>.zip: the three files Basalt installs
import fs from 'fs'; import zlib from 'zlib';
await import('./build.mjs');
const { id, version } = JSON.parse(fs.readFileSync('manifest.json', 'utf8'));
const parts = [], dir = []; let offset = 0;
for (const name of ['manifest.json', 'main.js', 'styles.css']) {
  const data = fs.readFileSync(name), packed = zlib.deflateRawSync(data), n = Buffer.from(name), crc = zlib.crc32(data);
  const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(8, 8); local.writeUInt32LE(0x00210000, 10); local.writeUInt32LE(crc, 14); local.writeUInt32LE(packed.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(n.length, 26);
  const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(8, 10); central.writeUInt32LE(0x00210000, 12); central.writeUInt32LE(crc, 16); central.writeUInt32LE(packed.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(n.length, 28); central.writeUInt32LE(offset, 42);
  parts.push(local, n, packed); dir.push(central, n); offset += local.length + n.length + packed.length;
}
const cd = Buffer.concat(dir), end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(3, 8); end.writeUInt16LE(3, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync(`dist/${id}-${version}.zip`, Buffer.concat([...parts, cd, end]));
console.log(`dist/${id}-${version}.zip`);
