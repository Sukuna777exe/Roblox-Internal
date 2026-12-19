// tools/xref.js - scan the 1602 in-process image dump for code references.
// usage: node tools/xref.js <dump> <rva-hex> [more rvas...]
// Prints direct CALL rel32 and RIP-relative LEA/MOV references to each RVA.
const fs = require('fs');
const file = process.argv[2];
const targets = process.argv.slice(3).map(s => parseInt(s, 16));
const buf = fs.readFileSync(file);
if (buf[0] !== 0x4D || buf[1] !== 0x5A) { console.error('not an MZ dump'); process.exit(1); }
const peOff = buf.readUInt32LE(0x3C);
const nSec = buf.readUInt16LE(peOff + 6);
const optSize = buf.readUInt16LE(peOff + 20);
const secOff = peOff + 24 + optSize;
const secs = [];
for (let i = 0; i < nSec; i++) {
  const o = secOff + i * 40;
  const name = buf.toString('latin1', o, o + 8).replace(/\0+$/, '');
  secs.push({
    name,
    va: buf.readUInt32LE(o + 12),
    vsize: buf.readUInt32LE(o + 8),
    raw: buf.readUInt32LE(o + 20),
    chars: buf.readUInt32LE(o + 36),
  });
}
const text = secs.find(s => s.name === '.text');
console.error('.text rva', text.va.toString(16), 'size', text.vsize.toString(16));
const start = text.va, end = Math.min(buf.length, text.va + text.vsize);
for (const t of targets) {
  const hits = [];
  for (let i = start; i + 5 <= end; i++) {
    const op = buf[i];
    if (op === 0xE8 || op === 0xE9) {           // call/jmp rel32
      const rel = buf.readInt32LE(i + 1);
      if (i + 5 + rel === t) hits.push({ at: i, kind: op === 0xE8 ? 'call' : 'jmp' });
    } else if (i + 7 <= end) {
      // 48/4C 8D/8B/89/03 ... modrm rip-relative (mod=00 rm=101)
      const b1 = buf[i + 1], b2 = buf[i + 2];
      if ((op === 0x48 || op === 0x4C) &&
          (b1 === 0x8D || b1 === 0x8B || b1 === 0x89 || b1 === 0x8D || b1 === 0x63) &&
          (b2 & 0xC7) === 0x05) {
        const rel = buf.readInt32LE(i + 3);
        if (i + 7 + rel === t) hits.push({ at: i, kind: 'rip' });
      } else if ((op === 0x8B || op === 0x89 || op === 0x8D) && (b1 & 0xC7) === 0x05) {
        const rel = buf.readInt32LE(i + 2);
        if (i + 6 + rel === t) hits.push({ at: i, kind: 'rip32' });
      }
    }
  }
  console.log('TARGET 0x' + t.toString(16) + ' refs=' + hits.length);
  for (const h of hits.slice(0, 80)) console.log('  0x' + h.at.toString(16) + ' ' + h.kind);
}
