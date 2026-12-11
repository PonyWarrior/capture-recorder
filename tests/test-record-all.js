// Offline check of record-all.js under node: fake Frida globals over a flat fake memory with a fake .text holding the
// three signatures, then drives its hooks like the client does (test_capture_tools.py next to it runs this).
//
//   node tests/test-record-all.js   (reads ../frida/record-all.js)
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'frida', 'record-all.js'), 'utf8');
const SIGS = JSON.parse(SRC.match(/\/\*SIGS\*\/\s*const SIGS = (\{[\s\S]*?\});\s*\/\*END\*\//)[1]);

function load(noRedact) {
  const MEM = new Uint8Array(0x80000), dv = new DataView(MEM.buffer), fail = new Set();   // fail: unreadable addresses
  class P {
    constructor(a) { this.a = a; }
    add(n) { return new P(this.a + Number(n)); }
    sub(p) { return new P(this.a - p.a); }
    toUInt32() { return this.a >>> 0; }
    toString() { return '0x' + this.a.toString(16); }
    readU8() { return MEM[this.a]; }
    readU16() { return dv.getUint16(this.a, true); }
    readU32() { return dv.getUint32(this.a, true); }
    readU64() { if (fail.has(this.a)) throw new Error('access violation'); const v = Number(dv.getBigUint64(this.a, true)); return {toNumber: () => v}; }
    readPointer() { return new P(Number(dv.getBigUint64(this.a, true))); }
    readByteArray(n) { return MEM.slice(this.a, this.a + n).buffer; }
  }
  const u32 = (a, v) => dv.setUint32(a, v, true), u64 = (a, v) => dv.setBigUint64(a, BigInt(v), true);
  const hex = s => s.split(' ').map(t => t === '??' ? 0 : parseInt(t, 16));

  // PE: one section, .text at 0x1000, the signatures in it with their fields filled in.
  u32(0x3c, 0x80); dv.setUint16(0x86, 1, true); dv.setUint16(0x94, 0, true); u32(0x88, 0x6af26d5e);
  MEM.set([...Buffer.from('.text')], 0x98); u32(0x98 + 8, 0x1000); u32(0x98 + 12, 0x1000);
  const FIELDS = {recv_commit: {cursor: 0x278, start: 0x268, end: 0x2a0, base: 0x298},
                  send_flush: {enc: 0x260, write: 0x258, base: 0x280}, send_locked: {stream: 0xc288, uselock: 0x242}};
  const at = {};
  let o = 0x1100;
  for (const [name, sig] of Object.entries(SIGS)) {
    if (sig.prologue) { MEM.set(hex(sig.prologue[0]), o); o += -sig.hook; }
    at[name] = o;
    MEM.set(hex(sig.pattern), o);
    for (const [f, off] of Object.entries(sig.fields)) u32(o + off, FIELDS[name][f]);
    for (const [f, offs] of Object.entries(sig.same || {})) for (const off of offs) u32(o + off, FIELDS[name][f] + (globalThis.SAME_BAD || 0));
    o += sig.pattern.split(' ').length + 0x40;
  }

  const hooks = {}, sent = [];
  const ctx = {
    Process: {
      getModuleByName: n => { if (n !== 'PathOfExile.exe') throw new Error('no'); return {base: new P(0), name: n}; },
      getCurrentThreadId: () => 1,
    },
    Memory: {
      scanSync(base, size, pattern) {
        const want = pattern.split(' ').map(t => t === '??' ? -1 : parseInt(t, 16)), hits = [];
        for (let i = base.a; i + want.length <= base.a + size; i++) {
          if (want.every((b, j) => b < 0 || MEM[i + j] === b)) hits.push({address: new P(i)});
        }
        return hits;
      },
    },
    Interceptor: { attach(p, cb) { hooks[p.a] = cb; } },
    send: (msg, data) => sent.push([msg, data]),
    setInterval: () => 0,
    rpc: {},
    RECORD_NO_REDACT: noRedact,
  };
  vm.runInNewContext(SRC, ctx);

  // One instance client (stream S, reached through IC+0xc288) and a 64-byte receive ring per stream.
  const streams = {};
  function stream(n) {
    if (streams[n]) return streams[n];
    const s = 0x10000 * (n + 1), ring = s + 0x1000, sbuf = s + 0x2000, ic = s + 0x8000;
    u64(s + 0x298, ring); u64(s + 0x2a0, ring + 64); u64(s + 0x280, sbuf); u64(ic + 0xc288, s);
    return (streams[n] = {s, ring, sbuf, ic});
  }
  const C = (s) => ({rbx: new P(s), rdi: new P(s)});
  const api = {
    recv(n, bytes, start = 0) {
      const {s, ring} = stream(n);
      bytes.forEach((b, i) => { MEM[ring + (start + i) % 64] = b; });
      u64(s + 0x268, start); u64(s + 0x278, bytes.length);
      hooks[at.recv_commit + SIGS.recv_commit.hook].call({context: C(s)});
    },
    write(n, bytes) {
      const {s, sbuf} = stream(n), w = Number(dv.getBigUint64(s + 0x258, true));
      MEM.set(bytes, sbuf + w); u64(s + 0x258, w + bytes.length);
    },
    flush(n) {
      const {s} = stream(n);
      hooks[at.send_flush + SIGS.send_flush.hook].call({context: C(s)});
      u64(s + 0x258, 0); u64(s + 0x260, 0);   // sent: both offsets back to 0
    },
    reset(n) { const {s} = stream(n); u64(s + 0x258, 0); u64(s + 0x260, 0); },
    // send_locked: parts are written in turn, with a flush between them (a full buffer) when there are several.
    send(n, parts, locked = true, misread = null) {
      const {s, ic} = stream(n), h = hooks[at.send_locked + SIGS.send_locked.hook], self = {};
      MEM[s + 0x242] = locked ? 1 : 0;
      h.onEnter.call(self, [new P(ic)]);
      if (locked) hooks[at.send_locked + SIGS.send_locked.locked_hook].call({context: C(s)});
      parts.forEach((p, i) => { if (i) api.flush(n); api.write(n, p); });
      // misread: onLeave's unlocked read sees these bytes at the message's start (a concurrent flush moved them)
      const at0 = stream(n).sbuf + Number(dv.getBigUint64(s + 0x258, true)) - parts[parts.length - 1].length;
      const saved = misread && MEM.slice(at0, at0 + misread.length);
      if (misread) MEM.set(misread, at0);
      h.onLeave.call(self);
      if (misread) MEM.set(saved, at0);
    },
    records() {
      ctx.rpc.exports.finish();
      const out = [];
      for (const [msg, data] of sent) {
        if (msg.type !== 'records') continue;
        let a = 0;
        for (const r of msg.records) { const k = r.kept ?? r.len; out.push({...r, hex: Buffer.from(data, a, k).toString('hex')}); a += k; }
      }
      return out;
    },
    sent,
    fail(n, on) { const a = stream(n).s + 0x260; if (on) fail.add(a); else fail.delete(a); },
  };
  return api;
}

const h = s => s.replace(/ /g, '');
const B = s => Buffer.from(h(s), 'hex');

// Instance connection, unredacted: framing by send_locked starts, a message split by a flush inside send_locked,
// several messages in one flush, an unlocked send, ring wrap.
{
  const g = load(true);
  g.send(0, [B('000f 0102030405')], false); g.flush(0);
  g.send(0, [B('000e 01')]); g.flush(0);
  g.recv(0, B('0011'));
  g.send(0, [B('0100 aa'), B('bbcc')]); g.flush(0);          // split by a flush inside the send
  g.send(0, [B('0101 01')]); g.send(0, [B('0102 0203')]); g.flush(0);
  g.recv(0, B('0200 0102 0304 0506'), 60);                   // wraps the 64-byte ring
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.dir, x.conn, x.hex, x.framed]), [
    ['C2S', 1, '000f0102030405', 'send'], ['C2S', 1, '000e01', 'send'], ['S2C', 1, '0011', undefined],
    ['C2S', 1, '0100aabbcc', 'send'], ['C2S', 1, '010101', 'send'], ['C2S', 1, '01020203', 'send'],
    ['S2C', 1, '02000102030405 06'.replace(' ', ''), undefined]]);
  assert.ok(r.every(x => x.len === x.hex.length / 2 && !('kept' in x)));
  const meta = g.sent.find(([m]) => m.type === 'recorder')[0];
  assert.ok(meta.t0 && meta.hooks.send_locked.fields.stream === 0xc288);
  assert.ok(Object.values(meta.hooks).every(h => /^([0-9a-f]{2} ){15}[0-9a-f]{2}$/.test(h.first)));
}

// Redaction: instance ticket and hello, instance 0x0027, every login C2S, login 0x0004, 0x0014 and 0x0016 (the official
// server's instance info), every C2S of a connection without an opening.
{
  const g = load(false);
  g.send(0, [B('000f 0102030405')], false); g.flush(0);
  g.send(0, [B('000e 01')]); g.flush(0);
  g.send(0, [B('0100 aa')]); g.flush(0); g.recv(0, B('0027 0a0b')); g.recv(0, B('0005 01'));
  g.write(1, B('0002 0102')); g.flush(1);
  g.recv(1, B('0004 0909')); g.recv(1, B('0014 0808')); g.recv(1, B('0016 0a0a0a')); g.recv(1, B('0005 0707'));
  g.write(2, B('0001 0606')); g.flush(2); g.recv(2, B('0003 0505')); g.recv(2, B('0014 0404')); g.recv(2, B('0016 0b')); g.recv(2, B('0027 03'));
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.dir, x.hex, x.len, x.kept]), [
    [1, 'C2S', '000f', 7, 2], [1, 'C2S', '000e', 3, 2], [1, 'C2S', '0100aa', 3, undefined],
    [1, 'S2C', '0027', 4, 2], [1, 'S2C', '000501', 3, undefined],
    [2, 'C2S', '0002', 4, 2], [2, 'S2C', '0004', 4, 2], [2, 'S2C', '0014', 4, 2], [2, 'S2C', '0016', 5, 2],
    [2, 'S2C', '00050707', 4, undefined],
    [3, 'C2S', '0001', 4, 2], [3, 'S2C', '00030505', 4, undefined], [3, 'S2C', '0014', 4, 2], [3, 'S2C', '0016', 3, 2],
    [3, 'S2C', '0027', 3, 2]]);
}

// A reused stream object: bytes left over from the old connection are not glued to the new one's opener.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0100 aa'), B('bb')]);                         // "0100aa" flushed inside the send ...
  g.reset(0);                                                // ... then the socket dies before "bb" is flushed
  g.send(0, [B('000f 02')], false); g.flush(0);               // the new connection's ticket
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed]), [
    [1, '000f', 2, 'send'], [1, '0100aa', undefined, 'send'], [2, '000f', 2, 'send']]);
}

// A split message whose continuation starts 00 0f is not a new connection.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0100 aa'), B('000f cc')]); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed]), [
    [1, '000f', 2, 'send'], [1, '0100aa000fcc', undefined, 'send']]);
}
// A login message with id 0x000f (written without send_locked) does not turn the login connection into an instance
// one; a message still open at detach is recorded as held.
{
  const g = load(false);
  g.write(0, B('0002 01')); g.flush(0);
  g.write(0, B('000f 99')); g.flush(0);
  g.send(1, [B('000f 01')], false); g.flush(1);
  g.send(1, [B('0100 aa'), B('bb')]);                         // "0100aa" flushed inside the send, "bb" never
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed, x.held]), [
    [1, '0002', 2, 'flush', undefined], [1, '000f', 2, 'flush', undefined],
    [2, '000f', 2, 'send', undefined], [2, '0100aa', undefined, 'send', true]]);
}

// 00 02 after an open message is taken as a new (login) connection, marked guessed.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0100 aa'), B('0002 cc')]); g.flush(0);
  const r = g.records(), conns = g.sent.filter(([m]) => m.type === 'conn').map(([m]) => m);
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept]), [[1, '000f', 2], [1, '0100aa', undefined], [2, '0002', 2]]);
  assert.ok(conns[1].reused && conns[1].guessed);
}

// An instance message with id 0x0002 emitted after its send_locked call is a login opener, whatever id was read at its
// start (fail-closed): a stream object reused for a login socket while an instance 0x0002 was unsent must not keep the
// instance rule. (No instance message 0x0002 is known.)
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0002 aa')]); g.flush(0);
  g.send(0, [B('0100 bb')]); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept]), [[1, '000f', 2], [2, '0002', 2], [2, '0100', 2]]);
}
// A reused stream object whose new ticket's start was misread at onLeave (rejected as a send start): the ticket is
// still cut off at that start and redacted, not glued onto the old connection's leftover.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0100 aa'), B('bb')], false);   // its first part flushed inside the call, then the socket goes
  g.reset(0);
  g.send(0, [B('000f 0102030405')], false, B('0123')); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept]), [[1, '000f', 2], [1, '0100aa', undefined], [1, '000f', 2]]);
}
// A login stream object reused for an instance socket whose ticket start is misread stays a login connection: the
// instance server's 0x0027 (next ticket and key) is still redacted.
{
  const g = load(false);
  g.write(0, B('0002 0102')); g.flush(0);
  g.send(0, [B('000f 0102030405')], false, B('0123')); g.flush(0);
  g.recv(0, B('0027 0a0b')); g.recv(0, B('0005 01'));
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.dir, x.hex, x.kept]), [
    [1, 'C2S', '0002', 2], [1, 'C2S', '000f', 2], [1, 'S2C', '0027', 2], [1, 'S2C', '000501', undefined]]);
}
// A fresh stream object whose 0x000f is cut late (flushed inside its call) after the server's 0x0011 was read: still
// one instance connection, not a reused one.
{
  const g = load(false);
  g.send(0, [B('000f 0102'), B('')], false);
  g.recv(0, B('0011 01'));
  g.send(0, [B('0100 aa')], false); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.dir, x.hex, x.kept]), [
    [1, 'S2C', '001101', undefined], [1, 'C2S', '000f', 2], [1, 'C2S', '0100aa', undefined]]);
  assert.strictEqual(g.sent.filter(([m]) => m.type === 'conn').length, 1);
}
// A redacted message of only its id (2 bytes) is still marked kept, so the decoder shows [redacted].
{
  const g = load(false);
  g.send(0, [B('000f 0102'), B('')], false);
  g.send(0, [B('000e'), B('')], false); g.send(0, [B('0100 aa')], false); g.flush(0);
  assert.deepStrictEqual(g.records().map(x => [x.hex, x.kept]),
    [['000f', 2], ['000e', 2], ['0100aa', undefined]]);
}
// A reused stream object after a socket died with two unflushed send_locked messages: their stale starts neither
// reject the new ticket's start nor cut the ticket (whose body would then be kept in full).
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0100 aa')], false); g.send(0, [B('0101 bb')], false);
  g.reset(0);
  g.send(0, [B('000f 0102030405')], false); g.flush(0);
  assert.deepStrictEqual(g.records().map(x => [x.conn, x.hex, x.len, x.kept]), [[1, '000f', 3, 2], [2, '000f', 7, 2]]);
}
// A held 00 02 (open at detach) is redacted as a login opener too.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0002 aa'), B('bb')]);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed, x.held]), [[1, '000f', 2, 'send', undefined], [2, '0002', 2, 'flush', true]]);
}
// A send_locked start left by a socket torn down before its bytes were flushed does not frame the next socket's
// login opener as 'send': the login is seen and redacted.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.send(0, [B('0100 aa')], false);
  g.reset(0);
  g.write(0, B('0002 0102')); g.flush(0);
  g.write(0, B('0003 deadbeef')); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed]), [
    [1, '000f', 2, 'send'], [2, '0002', 2, 'flush'], [2, '0003', 2, 'flush']]);
}
// The same when the socket dies inside the send_locked call (buffer reset before onLeave, so no id is seen).
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  const write = g.write;
  g.write = (n, b) => { write(n, b); g.reset(n); };
  g.send(0, [B('0100 aa')]);
  g.write = write;
  g.write(0, B('0002 0102')); g.flush(0);
  g.write(0, B('0003 deadbeef')); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed]), [
    [1, '000f', 2, 'send'], [2, '0002', 2, 'flush'], [2, '0003', 2, 'flush']]);
}
// Instance messages sent outside send_locked (the client does: 0x00cc, 0x02ca, 0x0015, 0x0153) are recorded in full.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  g.write(0, B('00cc 0203')); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed]), [[1, '000f', 2, 'send'], [1, '00cc0203', undefined, 'flush']]);
}
// onLeave's unlocked read can miss (a flush running, or a freed stream object): a reused stream object's 0x000f ticket
// with no id seen still opens an instance connection.
{
  const g = load(false);
  g.write(0, B('0002 0102')); g.flush(0);
  g.write(0, B('0003 deadbeef')); g.flush(0);
  const write = g.write;
  g.write = (n, b) => { write(n, b); g.fail(n, true); };
  g.send(0, [B('000f 01')]);
  g.write = write; g.fail(0, false);
  g.flush(0);
  g.send(0, [B('0100 aa')]); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed]), [
    [1, '0002', 2, 'flush'], [1, '0003', 2, 'flush'], [2, '000f', 2, 'send'], [2, '0100aa', undefined, 'send']]);
}
// An instance 0x0002 message whose id read missed, cut by a flush inside the next send_locked call: still one
// instance message (an id-less start counts while a call runs), not a login opener.
{
  const g = load(false);
  g.send(0, [B('000f 01')], false); g.flush(0);
  const write = g.write;
  g.write = (n, b) => { write(n, b); g.fail(n, true); };
  g.send(0, [B('0002 aa')]);
  g.write = write; g.fail(0, false);
  g.send(0, [B('0101 01'), B('02')]); g.flush(0);
  const r = g.records();
  assert.deepStrictEqual(r.map(x => [x.conn, x.hex, x.kept, x.framed]), [
    [1, '000f', 2, 'send'], [1, '0002aa', undefined, 'send'], [1, '01010102', undefined, 'send']]);
}
// A build whose other uses of the ring start offset differ from the one read: refuse to load (fail closed).
globalThis.SAME_BAD = 8;
assert.throws(() => load(false), /recv_commit: start offsets differ/);
delete globalThis.SAME_BAD;

// Proton/GumJS preload mode: module from globalThis.protonRecorder, Win64 rcx (not SysV args[0]), recv() finish
// flushes and redacts held openers, clears the flush timer and stops further hooks.
{
  const MEM = new Uint8Array(0x80000), dv = new DataView(MEM.buffer);
  class P {
    constructor(a) { this.a = a; }
    add(n) { return new P(this.a + Number(n)); }
    sub(p) { return new P(this.a - p.a); }
    toUInt32() { return this.a >>> 0; }
    toString() { return '0x' + this.a.toString(16); }
    readU8() { return MEM[this.a]; }
    readU16() { return dv.getUint16(this.a, true); }
    readU32() { return dv.getUint32(this.a, true); }
    readU64() { const v = Number(dv.getBigUint64(this.a, true)); return {toNumber: () => v}; }
    readPointer() { return new P(Number(dv.getBigUint64(this.a, true))); }
    readByteArray(n) { return MEM.slice(this.a, this.a + n).buffer; }
  }
  const u32 = (a, v) => dv.setUint32(a, v, true), u64 = (a, v) => dv.setBigUint64(a, BigInt(v), true);
  const hex = s => s.split(' ').map(t => t === '??' ? 0 : parseInt(t, 16));
  u32(0x3c, 0x80); dv.setUint16(0x86, 1, true); dv.setUint16(0x94, 0, true); u32(0x88, 0x6b0cc6a3);
  MEM.set([...Buffer.from('.text')], 0x98); u32(0x98 + 8, 0x1000); u32(0x98 + 12, 0x1000);
  const FIELDS = {recv_commit: {cursor: 0x278, start: 0x268, end: 0x2a0, base: 0x298},
                  send_flush: {enc: 0x260, write: 0x258, base: 0x280}, send_locked: {stream: 0xc288, uselock: 0x242}};
  const at = {};
  let o = 0x1100;
  for (const [name, sig] of Object.entries(SIGS)) {
    if (sig.prologue) { MEM.set(hex(sig.prologue[0]), o); o += -sig.hook; }
    at[name] = o;
    MEM.set(hex(sig.pattern), o);
    for (const [f, off] of Object.entries(sig.fields)) u32(o + off, FIELDS[name][f]);
    for (const [f, offs] of Object.entries(sig.same || {})) for (const off of offs) u32(o + off, FIELDS[name][f]);
    o += sig.pattern.split(' ').length + 0x40;
  }
  const hooks = {}, sent = [];
  let recvCb = null, cleared = false, detached = false;
  const ctx = {
    protonRecorder: {base: '0x0', size: 0x80000, name: 'PathOfExileSteam.exe'},
    ptr: s => new P(parseInt(s, 16)),
    Process: {getCurrentThreadId: () => 1},
    Memory: {
      scanSync(base, size, pattern) {
        const want = pattern.split(' ').map(t => t === '??' ? -1 : parseInt(t, 16)), hits = [];
        for (let i = base.a; i + want.length <= base.a + size; i++) {
          if (want.every((b, j) => b < 0 || MEM[i + j] === b)) hits.push({address: new P(i)});
        }
        return hits;
      },
    },
    Interceptor: {attach(p, cb) { hooks[p.a] = cb; }, detachAll() { detached = true; }},
    send: (msg, data) => sent.push([msg, data]),
    recv: cb => { recvCb = cb; },
    setInterval: () => 42,
    clearInterval: id => { if (id === 42) cleared = true; },
  };
  vm.runInNewContext(SRC, ctx);
  assert.strictEqual(sent.find(([m]) => m.type === 'recorder')[0].redact, true);
  const s = 0x10000, ring = s + 0x1000, sbuf = s + 0x2000, ic = s + 0x8000;
  u64(s + 0x298, ring); u64(s + 0x2a0, ring + 64); u64(s + 0x280, sbuf); u64(ic + 0xc288, s);
  const h = hooks[at.send_locked + SIGS.send_locked.hook];
  const doSend = (parts) => {
    const self = {context: {rcx: new P(ic)}};
    MEM[s + 0x242] = 0;
    // Pass bogus args[0] to confirm Win64 rcx is used under Proton instead of SysV rdi.
    h.onEnter.call(self, [new P(0xdead)]);
    parts.forEach((p, i) => {
      if (i) { hooks[at.send_flush + SIGS.send_flush.hook].call({context: {rbx: new P(s)}}); u64(s + 0x258, 0); u64(s + 0x260, 0); }
      const w = Number(dv.getBigUint64(s + 0x258, true));
      MEM.set(p, sbuf + w); u64(s + 0x258, w + p.length);
    });
    h.onLeave.call(self);
  };
  doSend([B('000f 010203')]);
  hooks[at.send_flush + SIGS.send_flush.hook].call({context: {rbx: new P(s)}}); u64(s + 0x258, 0); u64(s + 0x260, 0);
  // Held 00 02 login opener at finish must be flushed, reopened as login and redacted (regression check).
  doSend([B('0002 deadbeef'), B('cafe')]);
  // Non-finish message must re-arm recv() without stopping.
  recvCb({type: 'ping'});
  assert.strictEqual(cleared, false);
  assert.strictEqual(detached, false);
  recvCb({type: 'finish'});
  assert.strictEqual(cleared, true);
  assert.strictEqual(detached, true);
  // Hooks after finish must not emit any more records.
  MEM.set(B('0005 99'), ring); u64(s + 0x268, 0); u64(s + 0x278, 3);
  hooks[at.recv_commit + SIGS.recv_commit.hook].call({context: {rbx: new P(s)}});
  const recs = [];
  for (const [msg, data] of sent) {
    if (msg.type !== 'records') continue;
    let a = 0;
    for (const r of msg.records) { const k = r.kept ?? r.len; recs.push({...r, hex: Buffer.from(data, a, k).toString('hex')}); a += k; }
  }
  assert.deepStrictEqual(recs.map(x => [x.conn, x.hex, x.kept, x.held]),
    [[1, '000f', 2, undefined], [2, '0002', 2, true]]);
  assert.ok(sent.some(([m]) => m.type === 'finished' && m.seq === 2));
}
console.log('record-all.js: ok');
