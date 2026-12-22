/*
 * 06-threadscan.js - APP 06 (ThreadScan). This one is a clean win.
 *
 * frida's helper threads are named by GLib: gmain, gdbus, gum-js-loop,
 * pool-frida. Every comm-based detector in the world looks for exactly those.
 *
 * A thread's name is not a secret the kernel guards: /proc/self/task/<tid>/comm
 * is writable BY THE PROCESS ITSELF. So we open it and write a different name.
 * No patching, no Stalker, no symbol lookups - and it defeats the entire first
 * generation of thread detection permanently.
 *
 * Note which probe still fires afterwards, and why:
 *   svc.task.comm   defeated  - the blacklist has nothing left to match
 *   svc.task.growth defeated  - the names are now on the allowlist
 *   svc.task.allow  defeated  - same
 * ...which is exactly the point app 06 is making: name-matching is a losing
 * game for the defender, and the allowlist only buys them the requirement that
 * you COLLIDE with a real name instead of inventing one.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

/* Real Android thread names, taken from a clean process on this device, so a
 * collision check against "names that exist" also passes. */
const COVER = [
  'mali-cmar-backe', 'mali-mem-purge', 'mali-utility-wo', 'hwuiTask0',
  'hwuiTask1', 'pool-7-thread-1', 'pool-7-thread-2', 'pool-8-thread-1',
  'Jit thread pool', 'queued-work-loo', 'android.bg', 'TracingMuxer',
];

const KNOWN_FRIDA = [
  'gmain', 'gdbus', 'gum-js-loop', 'pool-frida', 'frida-main-loop',
  'pool-spawner', 'gum-modify-thread-worker', 'frida-eternal-agent',
  // firda 17.30.0 replacements - renamed once already, still a fixed list
  'hwui-worker', 'jit-thread-pool', 'gpool', 'gwork', 'pool-worker2',
  'hwinputsysio', 'jit-compiler-thread', 'media-codec-input-worker',
];

function disguise() {
  const before = L.procTasks();
  let renamed = 0, i = 0;
  before.forEach(function (t) {
    if (KNOWN_FRIDA.indexOf(t.comm) === -1) return;
    const cover = COVER[i++ % COVER.length];
    if (L.renameThread(t.tid, cover)) {
      L.ok('tid ' + t.tid + ': ' + t.comm + ' -> ' + cover);
      renamed++;
    } else {
      L.bad('tid ' + t.tid + ': could not write comm');
    }
  });
  return { renamed: renamed, total: before.length };
}

setTimeout(function () {
  L.log('threads before:');
  L.procTasks().forEach((t) => console.log('    ' + t.tid.padStart(7) + '  ' + t.comm));
  const r = disguise();
  L.ok('renamed ' + r.renamed + ' of ' + r.total + ' threads');
  L.log('threads after:');
  L.procTasks().forEach((t) => console.log('    ' + t.tid.padStart(7) + '  ' + t.comm));

  // frida spawns more threads later (script workers, the exception handler),
  // so keep the disguise fresh
  setInterval(function () {
    const again = disguise();
    if (again.renamed) L.ok('re-disguised ' + again.renamed + ' new threads');
  }, 1500);
}, 1500);
