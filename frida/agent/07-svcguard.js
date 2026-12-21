/*
 * 07-svcguard.js - APP 07 (SvcGuard). The one where hooking makes it worse.
 *
 * Standard anti-anti-frida practice is to hook open/openat/read/access so the
 * app cannot see /data/local/tmp/frida-server or the frida lines in
 * /proc/self/maps. Against SvcGuard that is not merely useless, it is how you
 * get caught: the app asks libc AND the kernel the same question and compares.
 * Your hook makes the two answers differ, and the difference is the detection.
 *
 * Run this and watch svc.diverge.exist flip from PASS to HIT. Then read the
 * second half for what to do instead.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const HIDE = ['frida', 'firda', 'gum', 'gadget', 'linjector', 're.frida'];
const hidden = (s) => !!s && HIDE.some((t) => s.indexOf(t) !== -1);

let blocked = 0;

function hookOpenat() {
  const openat = Module.findGlobalExportByName('openat');
  if (!openat) { L.bad('no openat export'); return; }
  Interceptor.attach(openat, {
    onEnter(args) {
      const path = args[1].isNull() ? '' : args[1].readCString();
      if (hidden(path)) {
        this.lie = true;
        this.path = path;
        args[1] = Memory.allocUtf8String('/nonexistent/' + Math.random());
      }
    },
    onLeave(retval) {
      if (this.lie) { blocked++; L.ok('libc openat("' + this.path + '") -> ENOENT'); }
    },
  });
  L.ok('hooked libc openat at ' + openat + ' (the "classic" bypass)');
}

setTimeout(function () {
  hookOpenat();
  setTimeout(function () {
    L.log('libc openat lied ' + blocked + ' time(s).');
    L.bad('Now look at the app: svc.diverge.exist is HIT.');
    L.log('The detector did this:');
    L.log('    int a = openat_via_libc("/data/local/tmp/frida-server");  // -> ENOENT, our lie');
    L.log('    int b = openat_via_svc  ("/data/local/tmp/frida-server");  // -> fd, the truth');
    L.log('    if ((a >= 0) != (b >= 0)) -> somebody is hooking libc');
    L.log('');
    L.log('What actually works against a svc-based detector:');
    L.log('  1. DO NOT HOOK LIBC. Leave it alone and the divergence probe passes.');
    L.log('     SvcGuard only detects hooking; it has no frida signature at all.');
    L.log('     Delete the frida-server binary from /data/local/tmp and the canary');
    L.log('     agrees both ways.');
    L.log('  2. Rewrite the detector\'s instruction stream with Stalker, so the');
    L.log('     svc never reaches the kernel. Expensive, and app 09\'s timing');
    L.log('     probe notices the 20x slowdown.');
    L.log('  3. Patch the svc sites in the target .so. app 07 checks its own');
    L.log('     opcode (svc.self.opcode) and app 08/11 diff the whole segment.');
    L.log('  4. Go under the syscall: a KernelSU module, or seccomp-notify.');
    L.log('     Nothing in userspace can tell, which is why svc.seccomp is');
    L.log('     reported as INFO rather than a verdict.');
  }, 4000);
}, 1500);
