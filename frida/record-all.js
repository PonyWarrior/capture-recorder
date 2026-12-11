// Record every game message after decryption (server 竊団lient) and before encryption (client 竊痴erver), on the login
// and the instance connection, for offline study (capture_decode.py). Self-contained.
//
//   python frida/run.py PathOfExileSteam.exe --follow --records logs/cap.jsonl frida/record-all.js
//
// README.md explains the hooks, the output and the checks. The hooks only copy bytes into
// a queue; a timer sends them to run.py in batches (binary, no hex on the game's threads).
//
// The hook sites are found by byte signature in .text, so the script needs no per-build address table. Every struct
// offset it reads is taken from the matched instructions themselves. Run capture_sigs.py <exe> to check a
// new build offline before attaching.
/*SIGS*/
const SIGS = {
  "recv_commit": {
    "why": "network_message_pump, after a message deserialised: cursor = its full length, ring start = its first byte",
    "pattern": "ff 50 10 4c 8b 83 ?? ?? 00 00 48 8b 83 ?? ?? 00 00 49 03 c0 48 89 83 ?? ?? 00 00 48 8b 8b ?? ?? 00 00 48 2b 8b ?? ?? 00 00 33 d2 48 f7 f1 48 89 93 ?? ?? 00 00",
    "hook": 3, "reg": "rbx",
    "fields": {"cursor": 6, "start": 13, "end": 30, "base": 37},
    "same": {"start": [23, 49]}
  },
  "send_flush": {
    "why": "network_socket_flush, under the stream lock, before encrypting [base+enc, base+write)",
    "pattern": "48 8b 93 ?? ?? 00 00 48 8b bb ?? ?? 00 00 48 2b fa 48 8b 8b ?? ?? 00 00 48 85 c9 74 ?? 48 85 ff 74 ?? 48 89 bd ?? ?? 00 00 48 03 93 ?? ?? 00 00",
    "hook": 0, "reg": "rbx",
    "fields": {"enc": 3, "write": 10, "base": 44}
  },
  "send_locked": {
    "why": "network_socket_send_locked(instanceClient, msg): one instance message per call; the locked path's write call",
    "pattern": "57 48 83 ec 30 48 8b f2 48 8b e9 48 8b b9 ?? ?? ?? ?? c6 87 ?? ?? 00 00 01 80 bf ?? ?? 00 00 00 74 ?? 48 8d 9f ?? ?? 00 00 48 8b cb ff 15 ?? ?? ?? ?? c6 44 24 28 01 48 89 5c 24 20 48 8b 06 48 8b d7 48 8b ce ff 50 08",
    "note": "the pattern skips the 15-byte register saves: some tools detour the function's first bytes at run time",
    "prologue": ["48 89 5c 24 10 48 89 6c 24 18 48 89 74 24 20", "ff 25 00 00 00 00"],
    "hook": -15, "locked_hook": 60, "reg": "rdi",
    "fields": {"stream": 14, "uselock": 27}
  }
};
/*END*/

const mod = globalThis.protonRecorder
  ? {name: globalThis.protonRecorder.name || 'PathOfExileSteam.exe',
     base: ptr(globalThis.protonRecorder.base), size: globalThis.protonRecorder.size}
  : (() => {
      for (const name of ['PathOfExileSteam.exe', 'PathOfExile.exe']) {
        try { return Process.getModuleByName(name); } catch (e) { }
      }
      return Process.enumerateModules()[0];   // the main module, whatever the exe is called
    })();
const LINK_TIME = mod.base.add(mod.base.add(0x3c).readU32() + 8).readU32();
const text = (() => {
  const pe = mod.base.add(mod.base.add(0x3c).readU32()), n = pe.add(6).readU16();
  let sec = pe.add(24 + pe.add(20).readU16());
  for (let i = 0; i < n; i++, sec = sec.add(40)) {
    // The name's 8 bytes compared as bytes: readCString(8) does not stop at the padding NULs.
    if (new Uint8Array(sec.readByteArray(8)).join() === '46,116,101,120,116,0,0,0') return {base: mod.base.add(sec.add(12).readU32()), size: sec.add(8).readU32()};
  }
  throw new Error('.text not found');
})();

// One match or nothing: a signature that matches twice would hook the wrong code.
const found = {};
for (const [name, sig] of Object.entries(SIGS)) {
  const hits = Memory.scanSync(text.base, text.size, sig.pattern);
  if (hits.length !== 1) throw new Error(`signature ${name}: ${hits.length} matches (want 1); see README.md`);
  const at = hits[0].address, fields = {};
  // A hook before the match must land on a known instruction start: the plain register saves or a detour's jump.
  if (sig.prologue && !sig.prologue.some(p => Memory.scanSync(at.add(sig.hook), p.split(' ').length, p).length === 1)) {
    throw new Error(`signature ${name}: unknown bytes at the hook (want ${sig.prologue.join(' or ')}); see README.md`);
  }
  for (const [f, off] of Object.entries(sig.fields)) fields[f] = at.add(off).readU32();
  // The pattern's other uses of a field (wildcards) must have the same offset, or the layout is not the one we know.
  for (const [f, offs] of Object.entries(sig.same || {})) {
    if (offs.some(o => at.add(o).readU32() !== fields[f])) throw new Error(`signature ${name}: ${f} offsets differ; see README.md`);
  }
  // The hook's first 16 bytes, read before any hook is attached: the session summary compares them with the exe file.
  const first = Array.from(new Uint8Array(at.add(sig.hook).readByteArray(16)), b => b.toString(16).padStart(2, '0')).join(' ');
  found[name] = {at, fields, first};
}
const R = found.recv_commit.fields, F = found.send_flush.fields, L = found.send_locked.fields;
const rva = p => '0x' + p.sub(mod.base).toString(16);

// ---- the queue: records' metadata and their bytes, sent every FLUSH_MS or when large ----
const FLUSH_MS = 200, FLUSH_BYTES = 1 << 20;
let meta = [], chunks = [], queued = 0, seq = 0, stopping = false;
const t0 = Date.now();
// The first message of a connection: login handshake 0x0002, instance ticket 0x000f. Seen again on a known stream
// object, the object was reused for a new socket, so it becomes a new connection.
const OPENERS = {0x0002: 'login', 0x000f: 'instance'};
// Credentials stay out of a capture (names and chat are blanked by run.py, scrub_capture.py). Only the id and length are
// kept of every client 竊痴erver login message (password digest, saved-login token, machine ids), the login result (its digest and data) and the instance
// ticket, and the login server's instance info (0x0014: the ticket and the instance key). A connection whose opening was
// not seen (attached mid-session) keeps only the ids of its client messages and of 0x0004 and 0x0014 (it may be the
// login connection). The instance hello 0x000e goes too (a digest of the ticket data and a 0x0014 value), and the
// instance server's 0x0027 (ConnectInstance, sent on every area change: the next instance's ticket and key).
// run.py --no-redact (globalThis.RECORD_NO_REDACT) keeps them all: local verification only.
const redact = !globalThis.RECORD_NO_REDACT;
// 0x0027 is no login message: listed for login too, so an instance connection left on a login connection's number
// (its ticket's start rejected) keeps it redacted.
// 0x0016: the official server's instance info (instance host, ticket and key), seen in the first official capture
// (2026-12-09); older or emulated servers may send it as 0x0014.
const REDACT = {login: {C2S: null, S2C: new Set([0x0004, 0x0014, 0x0016, 0x0027])},
                instance: {C2S: new Set([0x000f, 0x000e]), S2C: new Set([0x0027])},
                unknown: {C2S: null, S2C: new Set([0x0004, 0x0014, 0x0016, 0x0027])}};
function record(dir, stream, bytes, extra) {
  const c = conn(stream);
  const id = bytes.byteLength >= 2 ? new Uint8Array(bytes, 0, 2).reduce((a, b) => a << 8 | b, 0) : -1;
  // 0x000f opens an instance connection only at a send_locked start (the ticket always goes through it), so a login
  // message with that id can't turn the login connection into a less redacted one; 0x0002 only outside one (login
  // messages never go through send_locked), so an instance message with that id stays an instance message.
  if (dir === 'C2S' && id in OPENERS && (c.c2s || !c.kind) && extra.framed === (id === 0x000f ? 'send' : 'flush')) {
    if (c.c2s) {   // C2S only: a server message read before a late-cut opener is no sign of reuse
      c.id = nextConn++;
      // guessed: an open message was cut short for it (00 02 could also be that message's continuation)
      send({type: 'conn', conn: c.id, stream: c.stream, reused: true, guessed: c.guessed || undefined});
    }
    c.kind = OPENERS[id];
  }
  if (dir === 'C2S') c.guessed = false;   // a guess holds only for the chunk it was made for
  if (dir === 'C2S') c.c2s = (c.c2s || 0) + 1;
  const r = {seq: seq++, t: Date.now() - t0, dir, conn: c.id, len: bytes.byteLength};
  if (extra) Object.assign(r, extra);
  const rule = redact ? REDACT[c.kind || 'unknown'][dir] : undefined;
  if (rule !== undefined && (rule === null || rule.has(id))) {   // also on 2-byte ones (the decoder shows them [redacted]); a shorter one keeps nothing
    r.kept = bytes.byteLength >= 2 ? 2 : 0;
    bytes = bytes.slice(0, r.kept);
  }
  meta.push(r); chunks.push(bytes); queued += bytes.byteLength;
  if (queued >= FLUSH_BYTES) flush();
}
function flush() {
  if (!meta.length) return;
  const all = new Uint8Array(queued);
  let o = 0;
  for (const c of chunks) { all.set(new Uint8Array(c), o); o += c.byteLength; }
  const m = meta;
  meta = []; chunks = []; queued = 0;
  send({type: 'records', records: m}, all.buffer);
}
const flushTimer = setInterval(flush, FLUSH_MS);

// ---- connections: one per stream object; a stream object reused for a new socket starts a new one ----
const conns = new Map();
let nextConn = 1;
function conn(stream) {
  const k = stream.toString();
  let c = conns.get(k);
  if (!c) {
    c = {id: nextConn++, stream: k, sent: 0, pending: [], pendingAt: 0, starts: [], ids: new Map(), active: 0};
    conns.set(k, c);
    send({type: 'conn', conn: c.id, stream: k});
  }
  return c;
}

// ---- server 竊団lient: the message the pump just deserialised, straight from the decrypted receive ring ----
Interceptor.attach(found.recv_commit.at.add(SIGS.recv_commit.hook), function () {
  if (stopping) return;
  const s = this.context[SIGS.recv_commit.reg];
  const len = s.add(R.cursor).readU64().toNumber();
  if (len <= 0) return;
  const base = s.add(R.base).readPointer(), size = s.add(R.end).readPointer().sub(base).toUInt32();
  const start = s.add(R.start).readU64().toNumber();
  let bytes;
  if (start + len <= size) bytes = base.add(start).readByteArray(len);
  else {
    const a = new Uint8Array(len), first = size - start;
    a.set(new Uint8Array(base.add(start).readByteArray(first)), 0);
    a.set(new Uint8Array(base.readByteArray(len - first)), first);
    bytes = a.buffer;
  }
  record('S2C', s, bytes);
});

// ---- client 竊痴erver ----
// Content: flush captures [enc, write) of the send buffer, the bytes it is about to encrypt; every byte goes through
// here exactly once. Framing: an instance message starts where send_locked begins writing it (read under the lock);
// a flush outside a send_locked call ends the message being written. Login messages are written and flushed one at a
// time, so a flush chunk with no send_locked start in it is one message (framed: 'flush').
const inSend = new Set();   // thread ids inside send_locked
Interceptor.attach(found.send_locked.at.add(SIGS.send_locked.hook), {
  onEnter(args) {
    if (stopping) return;
    // Under Proton/Wine, Gum's args[0] reads Linux SysV rdi instead of Win64 rcx.
    const s = (globalThis.protonRecorder ? this.context.rcx : args[0]).add(L.stream).readPointer();
    this.tid = Process.getCurrentThreadId();
    inSend.add(this.tid);
    this.s = s;
    conn(s).active++;   // a start without an id still counts while its call runs (see sendStart)
    if (s.add(L.uselock).readU8() === 0) markStart(s);   // unlocked path: nothing else writes concurrently
  },
  onLeave() {
    if (this.tid !== undefined) inSend.delete(this.tid);
    if (stopping || !this.s) return;
    // The id each of its starts got, while still in the buffer: a start left by a socket torn down before its bytes
    // were flushed must not frame the next socket's first bytes as 'send' (a login opener would then not be seen).
    const c = conns.get(this.s.toString());
    if (!c) return;
    c.active--;
    // Read after the call released the stream lock: a flush running on another thread can make this read land on the
    // wrong bytes or miss. Ids are only used to reject a stale start (see sendStart), and a missed id falls back there.
    try {
      const enc = this.s.add(F.enc).readU64().toNumber(), write = this.s.add(F.write).readU64().toNumber();
      const base = this.s.add(F.base).readPointer();
      for (const p of c.starts) {
        if (c.ids.has(p)) continue;
        if (p >= c.sent && p - c.sent + 2 <= write - enc) {
          const at = base.add(enc + p - c.sent);
          c.ids.set(p, at.readU8() << 8 | at.add(1).readU8());
        } else if (p === c.pendingAt && c.pending.length) {   // its head already flushed, the message not yet complete
          const head = concat(c.pending);
          if (head.length >= 2) c.ids.set(p, head[0] << 8 | head[1]);
        }
      }
    } catch (e) {}   // stream object freed inside the call (socket torn down)
  }
});
Interceptor.attach(found.send_locked.at.add(SIGS.send_locked.locked_hook), function () {
  if (stopping) return;
  markStart(this.context[SIGS.send_locked.reg]);
});
function markStart(s) {
  const c = conn(s);
  const p = c.sent + s.add(F.write).readU64().toNumber() - s.add(F.enc).readU64().toNumber();
  // Starts only grow on one socket. One at or below an earlier start means the buffer was reset under a reused stream
  // object: the starts at or past it belong to a dead socket's unsent messages and would cut or misframe the new ones.
  if (c.starts.length && c.starts[c.starts.length - 1] >= p) {
    c.starts = c.starts.filter(q => q < p);
    for (const q of [...c.ids.keys()]) if (q >= p) c.ids.delete(q);
  }
  c.starts.push(p);
}
Interceptor.attach(found.send_flush.at.add(SIGS.send_flush.hook), function () {
  if (stopping) return;
  const s = this.context[SIGS.send_flush.reg];
  const enc = s.add(F.enc).readU64().toNumber(), write = s.add(F.write).readU64().toNumber();
  if (write <= enc) return;
  const c = conn(s);
  const bytes = new Uint8Array(s.add(F.base).readPointer().add(enc).readByteArray(write - enc));
  // A reused stream object: the new connection's opener must not be glued to bytes left over from the old one. With a
  // message still open, a chunk starting 00 0f is its continuation unless send_locked marked a start right here (the
  // instance ticket is always sent through it); 00 02 (login, written without send_locked) is taken as an opener:
  // a wrong guess over-redacts, the other way round would leave credentials in.
  const head = bytes.length >= 2 ? bytes[0] << 8 | bytes[1] : -1;
  const startsHere = sendStart(c, c.sent, bytes);
  if (c.c2s && c.pending.length && head in OPENERS && (head === 0x0002 || startsHere)) {
    const left = concat(c.pending).slice();
    record('C2S', s, left.buffer, {framed: sendStart(c, c.pendingAt, left) ? 'send' : 'flush'});
    c.guessed = !startsHere;
    c.pending = []; c.pendingAt = c.sent; c.starts = c.starts.filter(p => p >= c.sent);
    for (const p of c.ids.keys()) if (p < c.sent) c.ids.delete(p);
  }
  c.pending.push(bytes);
  c.sent += bytes.length;
  cut(s, c, !inSend.has(Process.getCurrentThreadId()));
});
// Emit the complete messages among the captured bytes: [point, next point) for the start points, plus the end of the
// capture when no message is being written.
// A send_locked start at p whose message (buf) begins with the id seen there when the call returned. A start with no id
// seen (its bytes flushed before onLeave, or onLeave's unlocked read missed) counts. A 00 02 message when no send_locked
// call on that stream is running never counts, whatever id was seen: it is the next socket's login opener after a
// socket torn down with unsent bytes, and it must open a login connection. (An instance 0x0002 flushed outside a
// send_locked call then reopens the connection as login and over-redacts: never seen in a capture.)
function sendStart(c, p, buf) {
  if (!c.starts.includes(p)) return false;
  if (buf.length < 2) return true;
  const id = buf[0] << 8 | buf[1];
  if (id === 0x0002 && c.active === 0) return false;
  return !c.ids.has(p) || c.ids.get(p) === id;
}
function cut(s, c, clean) {
  const points = c.starts.filter(p => p > c.pendingAt && p < c.sent);
  if (clean) points.push(c.sent);
  if (!points.length) return;
  const buf = concat(c.pending), from = c.pendingAt;
  let at = from;
  for (const p of points) {
    if (p > at) {
      const m = buf.slice(at - from, p - from);
      record('C2S', s, m.buffer, {framed: sendStart(c, at, m) ? 'send' : 'flush'});
    }
    at = p;
  }
  c.pending = at < c.sent ? [buf.slice(at - from)] : [];
  c.pendingAt = at;
  c.starts = c.starts.filter(p => p >= at);
  for (const p of c.ids.keys()) if (p < at) c.ids.delete(p);
}
function concat(list) {
  if (list.length === 1) return list[0];
  const n = list.reduce((a, b) => a + b.length, 0), out = new Uint8Array(n);
  let o = 0;
  for (const b of list) { out.set(b, o); o += b.length; }
  return out;
}

send({type: 'recorder', t0: new Date(t0).toISOString(), build_link_time: '0x' + LINK_TIME.toString(16), module: mod.name,
      redact, hooks: Object.fromEntries(Object.entries(found).map(([k, v]) => [k, {hook: rva(v.at.add(SIGS[k].hook)), fields: v.fields, first: v.first}]))});
function finish() {
  // C2S bytes held for a message still being written: record them as they are, so nothing is lost at detach
  for (const c of conns.values()) {
    if (!c.pending.length) continue;
    const held = concat(c.pending).slice();
    record('C2S', c.stream, held.buffer, {framed: sendStart(c, c.pendingAt, held) ? 'send' : 'flush', held: true});
    c.pending = []; c.pendingAt = c.sent; c.starts = []; c.ids.clear();
  }
  flush();
  return seq;
}
if (typeof rpc !== 'undefined') {
  rpc.exports = {
    finish,
    // Frida calls this at unload: records made between finish() and the detach go out too (if Frida still delivers them).
    dispose() { flush(); },
  };
}
if (globalThis.protonRecorder && typeof recv === 'function') {
  (function waitFinish() {
    recv(function (message) {
      if (!message || message.type !== 'finish') { waitFinish(); return; }
      if (!stopping) {
        finish();
        stopping = true;
        if (typeof clearInterval === 'function') clearInterval(flushTimer);
        if (typeof Interceptor !== 'undefined' && typeof Interceptor.detachAll === 'function') Interceptor.detachAll();
      }
      send({type: 'finished', seq: seq});
    });
  })();
}
