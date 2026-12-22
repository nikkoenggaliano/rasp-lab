/*
 * 03-javaguard.js - defeat APP 03 (JavaGuard).
 *
 * Every detector is java.io / java.net / RootBeer, so every detector is a
 * method we can replace. Two strategies, both here:
 *
 *   1. SURGICAL - lie to the primitives (File.exists, Socket.connect,
 *      BufferedReader.readLine) so the detectors run and come back clean.
 *      Slower to write, but the app's own logic stays intact, which matters
 *      when the app does something with the data besides deciding.
 *   2. BLUNT - replace runProbes/revealFlag. One line, and obviously wrong if
 *      anything downstream re-derives the verdict (see app 02 and app 10).
 *
 *   frida -U -f id.nikko.rasplab.javaguard -l lib/rasplab.js -l 03-javaguard.js
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';
L.whenClass([
  'com.scottyab.rootbeer.RootBeer',
  'id.nikko.rasplab.javaguard.MainActivity',
], function () {
  const HIDE = ['frida', 'firda', 'gum', 'gadget', 'linjector', 're.frida', 'xposed', 'substrate'];
  const hidden = (s) => !!s && HIDE.some((t) => s.toLowerCase().indexOf(t) !== -1);

  // ---- 1a. the filesystem forgets about frida ------------------------------
  const JFile = Java.use('java.io.File');
  JFile.exists.implementation = function () {
    const p = this.getAbsolutePath();
    if (hidden(p)) { L.ok('File.exists -> false for ' + p); return false; }
    return this.exists();
  };

  // ---- 1b. /proc reads lose their incriminating lines ----------------------
  //
  // Two different things have to be filtered here, and the second one is the
  // one people forget:
  //   * lines that NAME frida (easy)
  //   * lines that describe the agent's mapping, which has no name at all:
  //     "46141000-46142000 rwxp 00000000 00:00 0" - a private, anonymous,
  //     executable region. There is no token to grep for; you have to
  //     recognise the SHAPE, which is exactly what the detector is doing.
  const MAPS_RE = /^([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+\S+\s+\S+\s*(.*)$/;
  function isAgentMapping(line) {
    const m = line.match(MAPS_RE);
    if (!m) return false;
    const perms = m[3], path = (m[4] || '').trim();
    if (perms[2] !== 'x' || perms[3] !== 'p') return false;
    const unbacked = path === '' || path.indexOf('[anon:') === 0 ||
                     path.indexOf('/memfd:') === 0 || path.indexOf('(deleted)') !== -1;
    return unbacked && path.indexOf('memfd:jit') === -1 && path !== '[vdso]';
  }

  const BR = Java.use('java.io.BufferedReader');
  BR.readLine.overload().implementation = function () {
    let line;
    do { line = this.readLine(); } while (line !== null && (hidden(line) || isAgentMapping(line)));
    return line;
  };

  // ---- 1c. loopback connects to frida ports are refused --------------------
  const Socket = Java.use('java.net.Socket');
  const InetSocketAddress = Java.use('java.net.InetSocketAddress');
  Socket.connect.overload('java.net.SocketAddress', 'int').implementation = function (addr, t) {
    try {
      const isa = Java.cast(addr, InetSocketAddress);
      const port = isa.getPort();
      if (port >= 27000 && port <= 27100) {
        L.ok('refusing Socket.connect to port ' + port);
        throw Java.use('java.net.ConnectException').$new('Connection refused');
      }
    } catch (e) { if (('' + e).indexOf('Connection refused') !== -1) throw e; }
    return this.connect(addr, t);
  };

  // ---- 1d. RootBeer always sober -------------------------------------------
  try {
    const RB = Java.use('com.scottyab.rootbeer.RootBeer');
    ['isRooted', 'isRootedWithoutBusyBoxCheck', 'detectRootManagementApps',
     'detectPotentiallyDangerousApps', 'detectTestKeys', 'checkForBusyBoxBinary',
     'checkForSuBinary', 'checkSuExists', 'checkForRWPaths', 'checkForDangerousProps',
     'checkForRootNative', 'detectRootCloakingApps'].forEach(function (m) {
      if (RB[m]) RB[m].overloads.forEach((o) => { o.implementation = function () { return false; }; });
    });
    L.ok('RootBeer: 12 methods pinned to false');
  } catch (e) { L.warn('RootBeer not loaded yet: ' + e); }

  // ---- 1e. thread names -----------------------------------------------------
  // Thread.getAllStackTraces only knows about threads ART attached, so frida's
  // helpers never appear there; this hook is for completeness.
  const Thread = Java.use('java.lang.Thread');
  Thread.getName.implementation = function () {
    const n = this.getName();
    return hidden(n) ? 'pool-2-thread-1' : n;
  };

  // JavaGuard reads /proc/self/task/<tid>/comm with Kotlin's File.readText(),
  // which goes through FileInputStream - NOT BufferedReader - so 1b does not
  // cover it. Rather than chase every IO path, change the thing being read:
  // a thread's comm is writable by its own process. Same trick as
  // 06-threadscan.js; load that script alongside this one.
  const RENAME = {
    gmain: 'mali-cmar-backe', gdbus: 'mali-mem-purge', 'gum-js-loop': 'hwuiTask0',
    'pool-frida': 'pool-7-thread-1', 'pool-spawner': 'pool-7-thread-2',
    'frida-main-loop': 'Jit thread pool',
  };
  function disguiseThreads() {
    let n = 0;
    L.procTasks().forEach(function (t) {
      const want = RENAME[t.comm];
      if (want && L.renameThread(t.tid, want)) n++;
    });
    return n;
  }
  L.ok('renamed ' + disguiseThreads() + ' frida threads');
  setInterval(disguiseThreads, 1500);

  L.log('JavaGuard is now reading a curated version of reality.');
  L.log('Blunt alternative, if you only want the flag:');
  L.log("  Java.use('id.nikko.rasplab.javaguard.MainActivity').revealFlag" +
        ".implementation = () => 'RASPLAB{...}'  // does not survive app02/app10");
});
