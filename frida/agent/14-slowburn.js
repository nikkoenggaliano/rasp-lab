/*
 * 14-slowburn.js - APP 14. Repair the damage instead of preventing it.
 *
 * SlowBurn arms a fuse on detection and crashes somewhere unrelated three to
 * twenty seconds later, so the usual workflow - crash, read backtrace, disable
 * what is on it - produces a dead end.
 *
 * You do not have to find the arming. Every displaced vector leaves a durable,
 * observable artefact, and all of them are repairable from a timer:
 *
 *   mprotect .text PROT_NONE  ->  a range of our module lost r-x. Put it back.
 *   corrupt function pointer  ->  a known slot holds 0xa5a5…. Restore it.
 *   stack canary overwrite    ->  not repairable; catch SIGABRT instead.
 *
 * This is a useful general pattern: against a protection that poisons state
 * and waits, polling for the poison is cheaper than finding the code that
 * applied it.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const MODULE = 'libslowburn.so';
const POISON = '0xa5a5a5a5a5a5a5a5';

let repairs = 0;
let originalSlot = null;
let slotAddr = null;

/** Find g_rl_callback_slot: a writable 8-byte cell holding a pointer into our own .text. */
function findCallbackSlot(mod) {
  const text = mod.enumerateRanges('r-x').filter((r) => r.size > 0x1000)[0];
  if (!text) return null;
  const lo = mod.base, hi = mod.base.add(mod.size);
  let found = null;
  mod.enumerateRanges('rw-').forEach(function (r) {
    if (found) return;
    for (let off = 0; off + 8 <= r.size; off += 8) {
      let v;
      try { v = r.base.add(off).readPointer(); } catch (e) { break; }
      if (v.compare(lo) >= 0 && v.compare(hi) < 0 &&
          v.compare(text.base) >= 0 && v.compare(text.base.add(text.size)) < 0) {
        found = { addr: r.base.add(off), value: v };
        return;
      }
    }
  });
  return found;
}

function repairTick() {
  const mod = Process.findModuleByName(MODULE);
  if (!mod) return;

  // 1. did our .text lose its executable bit?
  mod.enumerateRanges('---').forEach(function (r) {
    try {
      Memory.protect(r.base, r.size, 'r-x');
      repairs++;
      L.ok('repaired PROT_NONE on ' + r.base + ' (+' + r.size + ') -> r-x');
    } catch (e) {}
  });

  // 2. is the callback slot poisoned?
  if (slotAddr && originalSlot) {
    try {
      const now = slotAddr.readPointer();
      if (now.equals(ptr(POISON))) {
        slotAddr.writePointer(originalSlot);
        repairs++;
        L.ok('callback slot was poisoned with ' + POISON + ' - restored ' + originalSlot);
      }
    } catch (e) {}
  }
}

setTimeout(function () {
  const mod = Process.findModuleByName(MODULE);
  if (!mod) { L.bad(MODULE + ' not loaded'); return; }
  L.log(MODULE + ' @ ' + mod.base + ' size ' + mod.size);

  const slot = findCallbackSlot(mod);
  if (slot) {
    slotAddr = slot.addr; originalSlot = slot.value;
    L.ok('callback slot at ' + slotAddr + ' -> ' + originalSlot +
         ' (this is what RL_KILL_FPTR overwrites)');
  } else {
    L.warn('callback slot not located; the fptr vector will not be repaired');
  }

  setInterval(repairTick, 200);
  setInterval(function () {
    if (repairs) L.ok('total repairs: ' + repairs + ' - process still alive');
  }, 5000);

  L.log('');
  L.log('Not repaired: the stack-canary vector. For that, catch SIGABRT');
  L.log('(see 12-tripwire.js) or keep the detector from firing.');
  L.log('');
  L.log('The durable answer is to find the ARMING, not the crash. light_fuse()');
  L.log('is not exported but it is called from Java_..._scan, which is:');
  L.log("  Interceptor.attach(mod.findExportByName('Java_id_nikko_rasplab_slowburn_Native_scan'), …)");
  L.log('and then watch for the write that schedules the fuse.');
}, 1500);
