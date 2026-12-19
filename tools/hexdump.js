// tools/hexdump.js - dump bytes from the image dump. usage: node tools/hexdump.js <dump> <rva-hex> <len-hex>
const fs = require('fs');
const buf = fs.readFileSync(process.argv[2]);
const rva = parseInt(process.argv[3], 16);
const len = parseInt(process.argv[4] || '100', 16);
const start = rva & ~0xF;
for (let i = start; i < rva + len; i += 16) {
  const seg = buf.subarray(i, Math.min(i + 16, rva + len));
  const hex = Array.from(seg, b => b.toString(16).padStart(2, '0')).join(' ');
  console.log(i.toString(16).padStart(6, '0') + ': ' + hex);
}
