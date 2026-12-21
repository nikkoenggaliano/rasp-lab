/*
 * 90-flag-oracle.js - derive any lab app's flag WITHOUT satisfying its detectors.
 *
 * This is a design critique of the lab itself, and it generalises to every
 * product that does the same thing.
 *
 * The evidence-bound gate is:
 *     key = SHA256(salt || LE64(gate));  plaintext = ct XOR SHA256(key||i)
 * and the "clean" state is gate == 0. But 0 is not a secret. The salt is a
 * constant in .rodata, and so are the ciphertext and the tag. So anybody who
 * can read the library - which is anybody who has the APK - can compute the
 * key offline and never run a single detector.
 *
 * Binding a key to the detection state only helps if the clean state is
 * unpredictable: derived from a server nonce, from a hardware-backed key, from
 * something an attacker with the file cannot reproduce. Otherwise it raises
 * the bar from "patch a boolean" to "read a constant", which is not very far.
 *
 * Usage: attach to any lab app, it finds its own module and does the rest.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const APPS = {
  'libmapscan.so':   'app05',
  'libportprobe.so': 'app04',
  'libthreadscan.so':'app06',
  'libsvcguard.so':  'app07',
  'libintegrity.so': 'app08',
  'libantidbg.so':   'app09',
  'libunpack.so':    'app10',
  'libfortress.so':  'app11',
  'libraspguard.so': 'app02',
};

/* ---------------------------------------------------------------------------
 * SHA-256 in plain JS.
 *
 * Not because it is fun, but because it removes every dependency: no Java
 * bridge, no NativeFunction, no libcrypto. This script therefore runs on a
 * bare frida runtime against any process, which is the right property for a
 * tool whose whole point is "I do not need to interact with the target".
 * ------------------------------------------------------------------------- */
const K256 = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]);

function sha256(bytes) {
  const ror = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  const len = bytes.length;
  const withPad = len + 1 + ((56 - ((len + 1) % 64) + 64) % 64) + 8;
  const msg = new Uint8Array(withPad);
  msg.set(bytes);
  msg[len] = 0x80;
  const bits = len * 8;
  for (let i = 0; i < 8; i++) msg[withPad - 1 - i] = (bits / Math.pow(2, 8 * i)) & 0xff;

  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);

  for (let off = 0; off < withPad; off += 64) {
    for (let i = 0; i < 16; i++)
      w[i] = ((msg[off + i * 4] << 24) | (msg[off + i * 4 + 1] << 16) |
              (msg[off + i * 4 + 2] << 8) | msg[off + i * 4 + 3]) >>> 0;
    for (let i = 16; i < 64; i++) {
      const s0 = (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const t1 = (hh + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) >>> 0;
      const mj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + mj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }
  const out = [];
  for (let i = 0; i < 8; i++) {
    out.push((h[i] >>> 24) & 0xff, (h[i] >>> 16) & 0xff, (h[i] >>> 8) & 0xff, h[i] & 0xff);
  }
  return out;
}

/* little-endian integer encodings, matching rl_probe.h */
function le64(n) { const o = []; for (let i = 0; i < 8; i++) { o.push(n & 0xff); n = Math.floor(n / 256); } return o; }
function le32(n) { return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]; }

setTimeout(function () {
  let mod = null, slug = null;
  for (const name in APPS) {
    const m = Process.findModuleByName(name);
    if (m) { mod = m; slug = APPS[name]; break; }
  }
  if (!mod) { L.bad('no lab native module found in this process'); return; }
  L.log('module ' + mod.name + ' (' + slug + ') at ' + mod.base + ' size ' + mod.size);

  // self-test, so a broken SHA-256 does not look like a broken theory
  const abc = sha256([0x61, 0x62, 0x63]).map((b) => ('0' + b.toString(16)).slice(-2)).join('');
  if (abc !== 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') {
    L.bad('sha256 self-test failed: ' + abc); return;
  }

  // salt = SHA256("rasplab/<slug>")[:16]
  const saltFull = sha256(Array.from('rasplab/' + slug).map((c) => c.charCodeAt(0)));
  const salt = saltFull.slice(0, 16);
  const saltHex = salt.map((b) => ('0' + b.toString(16)).slice(-2)).join(' ');
  L.log('expected salt = ' + saltHex);

  // Scan the module's READABLE ranges, not [base, base+size). A loaded ELF has
  // PROT_NONE padding between its segments, and Memory.scanSync walks straight
  // into it: "access violation accessing 0x...".
  let hits = [];
  mod.enumerateRanges('r--').forEach(function (r) {
    try { hits = hits.concat(Memory.scanSync(r.base, r.size, saltHex)); } catch (e) {}
  });
  if (hits.length === 0) { L.bad('salt not found in the module'); return; }
  L.ok('salt found at ' + hits[0].address + ' (' + hits.length + ' occurrence(s))');

  const key = sha256(salt.concat(le64(0)));

  // Keystream for the clean state. Long enough for any flag in the lab.
  let ks = [];
  for (let i = 0; ks.length < 128; i++) ks = ks.concat(sha256(key.concat(le32(i))));

  /*
   * Layout-independent extraction.
   *
   * The obvious approach - "the ciphertext is the array right after the salt"
   * - does not survive the compiler. At -Os, with rl_unlock inlined, clang
   * splits the 43-byte CT: 32 bytes land in .rodata and the tail is
   * materialised as immediates inside the function. Chasing that is a waste of
   * time.
   *
   * Instead: every flag in this lab starts with "RASPLAB{". XOR that known
   * plaintext against the first 8 keystream bytes and you have a fixed 8-byte
   * needle that identifies the ciphertext wherever the compiler put it. This
   * is just a known-plaintext attack on a stream cipher, and it is the reason
   * you never encrypt a predictable prefix with a key the attacker can derive.
   */
  const KNOWN = 'RASPLAB{';
  const needle = [];
  for (let i = 0; i < KNOWN.length; i++) needle.push(KNOWN.charCodeAt(i) ^ ks[i]);
  const needleHex = needle.map((b) => ('0' + b.toString(16)).slice(-2)).join(' ');
  L.log('known-plaintext needle for "' + KNOWN + '" = ' + needleHex);

  let ctHits = [];
  mod.enumerateRanges('r--').forEach(function (r) {
    try { ctHits = ctHits.concat(Memory.scanSync(r.base, r.size, needleHex)); } catch (e) {}
  });
  if (ctHits.length === 0) {
    L.bad('ciphertext not found - is this a different build, or a different slug?');
    return;
  }
  L.ok('ciphertext located at ' + ctHits[0].address);

  let out = '';
  for (let i = 0; i < 120; i++) {
    let b;
    try { b = ctHits[0].address.add(i).readU8(); } catch (e) { break; }
    const ch = b ^ ks[i];
    if (ch < 0x20 || ch > 0x7e) break;
    out += String.fromCharCode(ch);
    if (ch === 0x7d /* '}' */) break;
  }

  const complete = out.charCodeAt(out.length - 1) === 0x7d;
  L.ok('FLAG (derived offline, detectors never consulted):');
  L.ok('    ' + out + (complete ? '' : '   <-- truncated'));
  if (!complete) {
    L.warn('Truncated at ' + out.length + ' bytes, and that is the compiler talking:');
    L.warn('at -Os clang keeps the first 32 bytes of the array in .rodata and');
    L.warn('materialises the tail as immediates inside the function. The tail is');
    L.warn('still in the binary - it is just in .text now. Disassemble');
    L.warn('Java_..._flag and read the movz/movk pairs, or rebuild the lab at -O0');
    L.warn('and watch the whole array reappear in one piece.');
  }
  L.log('');
  L.log('Note what was never involved: no probe ran, no hook was installed, the');
  L.log('evidence bitmap was not touched. gate == 0 is a constant, the salt is a');
  L.log('constant, and the ciphertext is in the file. Binding a key to the');
  L.log('detection state only buys you anything when the CLEAN state is');
  L.log('unpredictable - a server nonce, a hardware-backed key, something the');
  L.log('attacker holding the APK cannot reproduce. Otherwise it raises the bar');
  L.log('from "patch a boolean" to "read a constant", which is not very far.');
}, 2500);
