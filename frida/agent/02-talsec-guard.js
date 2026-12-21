/*
 * 02-talsec-guard.js - APP 02, and why 01's one-liner stops working.
 *
 * Run 01-talsec-java.js against app 02 first. The SDK goes quiet, exactly as
 * before - and the app lights up anyway, on a row that did not exist in app 01:
 *
 *     HIT  guard.consistency   the guard sees instrumentation and the SDK
 *                              reports nothing: freeRASP's delivery path has
 *                              been cut
 *
 * That is the shape of every "hardened" integration you will meet. The vendor
 * SDK is still the cheapest thing to silence; what changed is that silence is
 * now itself a signal, because a second detector with its own opinion is
 * watching whether the first one still agrees with reality.
 *
 * To actually pass app 02 you have to satisfy the GUARD, not the SDK:
 *   - guard.sdk.mapped      libsecurity.so / libclib.so must stay mapped
 *   - guard.sdk.integrity   their exported prologues must match the APK
 *   - guard.listener        the ThreatListener must stay registered
 *   - svc.maps.anonexec     no private anon/memfd executable mapping (that is
 *                           frida-agent-64.so, and you cannot wish it away
 *                           from inside the process)
 *   - svc.task.allow        no thread outside the Android vocabulary
 *   - svc.port.fp           frida-server must not answer /ws with a 101
 *
 * This script does the three that ARE reachable from here, to show how far
 * Java-side work gets you, and reports honestly on the two that are not.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

// --- 1. the thread names, which we CAN fix (see 06-threadscan.js) ----------
const RENAMES = {
  'gmain': 'mali-cmar-backe',
  'gdbus': 'mali-mem-purge',
  'gum-js-loop': 'hwuiTask0',
  'pool-frida': 'pool-7-thread-1',
  'pool-spawner': 'pool-7-thread-2',
  'frida-main-loop': 'Jit thread pool',
};

function renameFridaThreads() {
  let n = 0;
  L.procTasks().forEach(function (t) {
    const want = RENAMES[t.comm];
    if (want && L.renameThread(t.tid, want)) { n++; }
  });
  return n;
}

// --- 2. stop frida-server answering on 27042 --------------------------------
// You cannot do this from inside the target. It is a host-side decision:
//     adb shell su -c 'pkill frida-server'
//     frida-server -l 127.0.0.1:<random>    # app04's sweep still finds it
//     use frida-gadget instead of frida-server (no listening socket at all)

setTimeout(function () {
  const renamed = renameFridaThreads();
  L.ok('renamed ' + renamed + ' frida threads to Android-looking names');

  L.warn('still outstanding, and not fixable from inside this process:');
  L.warn('  svc.maps.anonexec  -> ' + L.suspiciousRanges().length +
         ' unbacked executable ranges (the agent image itself)');
  L.warn('  svc.port.fp        -> stop frida-server or use the gadget');
  L.log('That is the honest answer: app 02 is not a scripting problem any more.');
}, 2500);
