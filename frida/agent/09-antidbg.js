/*
 * 09-antidbg.js - APP 09 (AntiDbg). Fighting for the ptrace slot.
 *
 * AntiDbg forks a child that PTRACE_SEIZEs the app. Linux allows one tracer
 * per thread, so while that child holds the slot, frida's injector cannot
 * attach: ptrace returns EPERM.
 *
 * That matters for ATTACH. It does nothing against SPAWN, because with
 * `-f`/device.spawn() frida is already inside before the library that forks
 * the guard has even been loaded. This script shows both halves:
 *
 *   - it finds the guard and reports who holds the tracer slot
 *   - it kills the guard, which frees the slot... and immediately trips
 *     dbg.guard, because an unexpectedly empty slot is the signal
 *
 * The lesson is the ordering, not the kill: whoever runs first wins. Get in at
 * spawn and the guard never gets a slot to hold. Arrive late and you are
 * announcing yourself the moment you make room for your own ptrace.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

function statusField(field) {
  try {
    const txt = File.readAllText('/proc/self/status');
    const line = txt.split('\n').find((l) => l.indexOf(field) === 0);
    return line ? line.split(':')[1].trim() : null;
  } catch (e) { return null; }
}

setTimeout(function () {
  const tracer = parseInt(statusField('TracerPid:') || '0', 10);
  L.log('TracerPid = ' + tracer);
  if (tracer === 0) {
    L.ok('nothing holds the tracer slot - you spawned early enough, or the guard failed');
    L.log('(with device.spawn() the agent is inside before .init_array forks the guard)');
    return;
  }

  let who = '<unreadable>';
  try { who = File.readAllText('/proc/' + tracer + '/cmdline').replace(/\0/g, ' ').trim(); } catch (e) {}
  L.warn('pid ' + tracer + ' (' + who + ') owns the ptrace slot');
  L.log('While it does, `frida -U attach` gets EPERM from the injector.');

  const kill = new NativeFunction(Module.getGlobalExportByName('kill'), 'int', ['int', 'int']);
  const rc = kill(tracer, 9);
  L.ok('kill(' + tracer + ', SIGKILL) -> ' + rc);
  L.warn('The slot is free now. Watch dbg.guard go HIT on the next scan:');
  L.warn('  "guard was killed, the tracer slot is FREE"');
  L.log('');
  L.log('Doing this quietly means keeping TracerPid non-zero and equal to what');
  L.log('the app expects, i.e. taking the slot yourself with the same pid - which');
  L.log('you cannot, or forging the app\'s read of /proc/self/status - which is a');
  L.log('raw svc read, so see 07-svcguard.js for why that is a trap.');
}, 3000);
