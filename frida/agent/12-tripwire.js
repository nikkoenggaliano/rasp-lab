/*
 * 12-tripwire.js - APP 12. Survive the response, enumerate what you cannot.
 *
 * Seven detectors, seven kill vectors. Five of them deliver a SIGNAL, and a
 * signal is a contract with the kernel that you are allowed to join: install a
 * handler and the process keeps running.
 *
 * Two of them are not signals. exit_group and SIGKILL are issued as raw svc
 * inside libtripwire.so - there is no libc function in the path to hook, and
 * SIGKILL cannot be caught, blocked or ignored by anyone. For those you patch
 * the instruction stream or you make sure the detector never fires.
 *
 * This script does three things:
 *   1. installs handlers for the five catchable vectors
 *   2. counts the svc sites you would have to patch for the other two
 *   3. offers the cheap alternative - forge the scan result so no wire is ever
 *      pulled - and shows that the flag stays locked anyway
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const MODULE = 'libtripwire.so';
const CATCHABLE = {
  4:  'SIGILL',
  5:  'SIGTRAP  (brk #0)',
  6:  'SIGABRT  (abort / __stack_chk_fail)',
  7:  'SIGBUS   (corrupted function pointer)',
  11: 'SIGSEGV  (null deref / mprotect PROT_NONE)',
};

let caught = 0;

function installHandlers() {
  // sigaction with SA_ONSTACK|SA_SIGINFO, handler = a NativeCallback that
  // simply returns. For SIGSEGV/SIGBUS the faulting instruction is retried,
  // so we also need the fault to stop being a fault - see the note below.
  const sigaction = Module.findGlobalExportByName('sigaction');
  if (!sigaction) { L.bad('no sigaction export'); return; }
  const fn = new NativeFunction(sigaction, 'int', ['int', 'pointer', 'pointer']);

  const handler = new NativeCallback(function (signo, info, ctx) {
    caught++;
    L.ok('caught signal ' + signo + ' (' + (CATCHABLE[signo] || '?') + ') - process survives');
    // For a re-executed fault (SIGSEGV from PROT_NONE) returning would loop
    // forever, so repair the mapping from inside the handler.
    if (signo === 11) repairTextProtection();
  }, 'void', ['int', 'pointer', 'pointer']);

  Object.keys(CATCHABLE).forEach(function (s) {
    const act = Memory.alloc(152);                 // struct sigaction, arm64
    act.writePointer(handler);                     // sa_handler
    act.add(8).writeU64(0x08000004);               // SA_SIGINFO | SA_ONSTACK
    const rc = fn(parseInt(s, 10), act, NULL);
    L.log('  sigaction(' + s + ') -> ' + rc + '  ' + CATCHABLE[s]);
  });
  L.ok('handlers installed for ' + Object.keys(CATCHABLE).length + ' catchable vectors');
}

/** mprotect our own .text back to r-x if the app took PROT_EXEC away. */
function repairTextProtection() {
  const m = Process.findModuleByName(MODULE);
  if (!m) return;
  m.enumerateRanges('---').forEach(function (r) {
    try { Memory.protect(r.base, r.size, 'r-x'); } catch (e) {}
  });
}

setTimeout(function () {
  installHandlers();

  // ---- what you cannot catch -------------------------------------------
  const m = Process.findModuleByName(MODULE);
  if (m) {
    let svc = 0;
    m.enumerateRanges('r-x').forEach(function (r) {
      try { svc += Memory.scanSync(r.base, r.size, '01 00 00 d4').length; } catch (e) {}
    });
    L.warn('exit_group and SIGKILL are issued by ' + svc +
           ' raw svc sites in ' + MODULE + ' - no libc hook reaches them');
    L.warn('SIGKILL cannot be caught by anyone, including you.');
    L.log('To neutralise those two you patch the svc sites, or you keep');
    L.log('svc.maps.anonexec and svc.task.allow from firing in the first place:');
    L.log('  - rename the frida threads (see 06-threadscan.js)');
    L.log('  - the agent image itself cannot be hidden from inside the process');
  }

  // ---- the cheap alternative --------------------------------------------
  L.log('');
  L.log('Cheapest option: replace the JNI scan export so pull_wires() is never');
  L.log('reached. The UI goes green and nothing dies - but Java_..._flag runs');
  L.log('its own scan, so the flag stays LOCKED. See 05-mapscan.js for the');
  L.log('same display-vs-gate distinction.');

  setInterval(function () {
    if (caught) L.ok('survived ' + caught + ' kill attempt(s) so far');
  }, 5000);
}, 1500);
