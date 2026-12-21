/*
 * 13-deadman.js - APP 13. Do not fight the executioner; forge the proof.
 *
 * :reaper sends SIGKILL from another pid. You cannot catch it, block it,
 * ignore it, or hook it - there is nothing in :main to patch. Attacking the
 * response is a dead end and the app is right about that.
 *
 * What the app is wrong about is its key management. The heartbeat is
 *
 *     answer = SHA256(secret ‖ nonce ‖ LE64(gate))
 *
 * and `secret` is a 16-byte constant compiled into a library you are holding.
 * So we stop asking the app to prove anything: we read the nonce ourselves,
 * compute the answer for gate == 0, and write it faster than the app does.
 * The reaper is satisfied forever and you can instrument freely.
 *
 * Generalisation worth keeping: an out-of-process executioner is sound
 * architecture undone by a static secret. Derive the key per launch, pass it
 * over a channel the attacker cannot read, or anchor it in the TEE.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

/* The constant from lab/app13-deadman/src/main/cpp/native.cpp. In a real
 * engagement you would find it by disassembling the mac routine; here it is
 * quoted so the script is readable. */
const SECRET = [
  0x9f,0x2c,0x41,0xd8,0x6b,0x07,0xa3,0x55,0x1e,0xc4,0x30,0x88,0x72,0xfd,0x5a,0x16,
];

// --- SHA-256, no bridges, no libcrypto (see 90-flag-oracle.js) -------------
const K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);

function sha256(bytes) {
  const ror = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  const len = bytes.length;
  const total = len + 1 + ((56 - ((len + 1) % 64) + 64) % 64) + 8;
  const msg = new Uint8Array(total);
  msg.set(bytes); msg[len] = 0x80;
  const bits = len * 8;
  for (let i = 0; i < 8; i++) msg[total - 1 - i] = (bits / Math.pow(2, 8 * i)) & 0xff;
  const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                             0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const w = new Uint32Array(64);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++)
      w[i] = ((msg[off+i*4]<<24)|(msg[off+i*4+1]<<16)|(msg[off+i*4+2]<<8)|msg[off+i*4+3])>>>0;
    for (let i = 16; i < 64; i++) {
      const s0 = (ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>>3))>>>0;
      const s1 = (ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>>10))>>>0;
      w[i] = (w[i-16]+s0+w[i-7]+s1)>>>0;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1=(ror(e,6)^ror(e,11)^ror(e,25))>>>0, ch=((e&f)^(~e&g))>>>0;
      const t1=(hh+S1+ch+K[i]+w[i])>>>0;
      const S0=(ror(a,2)^ror(a,13)^ror(a,22))>>>0, mj=((a&b)^(a&c)^(b&c))>>>0;
      const t2=(S0+mj)>>>0;
      hh=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
    }
    h[0]=(h[0]+a)>>>0; h[1]=(h[1]+b)>>>0; h[2]=(h[2]+c)>>>0; h[3]=(h[3]+d)>>>0;
    h[4]=(h[4]+e)>>>0; h[5]=(h[5]+f)>>>0; h[6]=(h[6]+g)>>>0; h[7]=(h[7]+hh)>>>0;
  }
  const out = [];
  for (let i = 0; i < 8; i++)
    out.push((h[i]>>>24)&0xff,(h[i]>>>16)&0xff,(h[i]>>>8)&0xff,h[i]&0xff);
  return out;
}

let dir = null;
let beats = 0;

function forgeBeat() {
  if (!dir) return;
  let nonceBytes;
  try { nonceBytes = File.readAllBytes(dir + '/dm.nonce'); } catch (e) { return; }
  if (!nonceBytes || nonceBytes.byteLength !== 8) return;
  const n = Array.from(new Uint8Array(nonceBytes));

  // mac = SHA256(secret ‖ nonce ‖ LE64(0))  - we always claim a clean gate
  const mac = sha256(SECRET.concat(n).concat([0,0,0,0,0,0,0,0]));

  const out = new Uint8Array(40);
  out.set(n, 0);
  out.set(mac, 8);
  const f = new File(dir + '/dm.beat', 'wb');
  f.write(out.buffer);
  f.flush(); f.close();
  beats++;
}

/**
 * Silence the app's own honest heartbeat.
 *
 * Without this you are in a race: :main writes a beat proving the REAL gate
 * every 300ms, you write a forged one, and the reaper reads whichever landed
 * last. It only takes four consecutive honest reads to get you killed.
 *
 * Java_..._beat IS an export - the response is unhookable, the proof is not.
 */
function silenceHonestBeat() {
  const mod = Process.findModuleByName('libdeadman.so');
  if (!mod) { L.bad('libdeadman.so not loaded'); return false; }
  const beat = mod.findExportByName('Java_id_nikko_rasplab_deadman_Native_beat');
  if (!beat) { L.bad('beat export not found'); return false; }
  Interceptor.replace(beat, new NativeCallback(function () {
    return 0;              // "I beat, and the gate was clean". It did neither.
  }, 'int64', ['pointer', 'pointer']));
  L.ok('replaced ' + beat + ' - the app no longer writes its own beat');
  return true;
}

setTimeout(function () {
  silenceHonestBeat();
  Java.perform(function () {
    const ctx = Java.use('android.app.ActivityThread').currentApplication();
    dir = ctx.getFilesDir().getAbsolutePath();
    L.ok('files dir: ' + dir);
  });

  L.log('The response is kill(main, SIGKILL) from :reaper. There is no hook for');
  L.log('that, and this script does not try. It forges the proof instead.');

  // comfortably faster than the reaper's 700ms tick
  setInterval(forgeBeat, 150);
  setInterval(function () {
    L.ok('forged ' + beats + ' heartbeats claiming gate=0 - the reaper is satisfied');
  }, 4000);

  L.log('');
  L.log('Now instrument whatever you like: the real gate can be anything,');
  L.log('because the reaper never sees it. The secret was a constant in');
  L.log('libdeadman.so - find it with:');
  L.log("  Memory.scanSync(mod.base, mod.size, '9f 2c 41 d8 6b 07 a3 55')");
}, 1500);
