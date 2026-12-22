/*
 * rasplab.js - helpers shared by every bypass script in this lab.
 *
 * Frida 17 removed the Java/ObjC bridges from the JS runtime, so an agent that
 * uses `Java` has to import `frida-java-bridge` and be bundled. That is why
 * these sources live in agent/ and the runnable scripts in scripts/ are built
 * output. See tools/build-agents.sh.
 */
import Java from 'frida-java-bridge';

const L = {
  tag: 'rasplab',

  log(msg) { console.log('[*] ' + msg); },
  ok(msg) { console.log('[+] ' + msg); },
  warn(msg) { console.log('[!] ' + msg); },
  bad(msg) { console.log('[-] ' + msg); },

  /** Wait for a module to appear, then run cb(module). Survives late dlopen. */
  onModule(name, cb) {
    const m = Process.findModuleByName(name);
    if (m) { cb(m); return; }
    // Frida 17: Module.findExportByName(null, x) was REMOVED.
    // The replacement for a global lookup is Module.findGlobalExportByName(x).
    const dlopen = Module.findGlobalExportByName('android_dlopen_ext') ||
                   Module.findGlobalExportByName('dlopen');
    if (!dlopen) { L.bad('no dlopen export to watch for ' + name); return; }
    Interceptor.attach(dlopen, {
      onEnter(a) { this.path = a[0].isNull() ? '' : a[0].readCString(); },
      onLeave() {
        if (!this.path || this.path.indexOf(name) === -1) return;
        const mod = Process.findModuleByName(name);
        if (mod) cb(mod);
      },
    });
    L.log('waiting for ' + name + ' to be loaded');
  },

  /**
   * The ArtMethod* behind a java.lang.reflect.Method, i.e. the jmethodID.
   * For a method bound with RegisterNatives, ArtMethod+0x10 ("data_") holds
   * the raw native function pointer - which is how you find entry points in a
   * library that exports nothing but JNI_OnLoad.
   */
  artMethod(className, methodName, overloadIdx) {
    return Java.vm.withEnv((env) => {
      const cls = Java.use(className);
      const ms = cls[methodName].overloads;
      const m = ms[overloadIdx || 0];
      return ptr(m.handle.toString());
    });
  },

  /**
   * tids + comm for every thread, read straight out of /proc/self/task.
   *
   * IMPORTANT: do NOT use Process.enumerateThreads() for this. Frida CLOAKS
   * its own threads (and its own memory ranges, and its own file descriptors)
   * from its own enumeration APIs, so gmain / gum-js-loop / pool-frida simply
   * do not appear. A disguise script built on enumerateThreads() silently
   * renames nothing and you spend an hour wondering why the detector still
   * fires. procfs is not cloaked, because the kernel serves it.
   */
  procTasks() {
    const out = [];
    const opendir = Module.getGlobalExportByName('opendir');
    const readdir = Module.getGlobalExportByName('readdir');
    const closedir = Module.getGlobalExportByName('closedir');
    const fOpen = new NativeFunction(opendir, 'pointer', ['pointer']);
    const fRead = new NativeFunction(readdir, 'pointer', ['pointer']);
    const fClose = new NativeFunction(closedir, 'int', ['pointer']);

    const dir = fOpen(Memory.allocUtf8String('/proc/self/task'));
    if (dir.isNull()) return out;
    for (;;) {
      const ent = fRead(dir);
      if (ent.isNull()) break;
      // struct dirent64: ino(8) off(8) reclen(2) type(1) name[] -> offset 19
      const tid = ent.add(19).readCString();
      if (!tid || tid[0] === '.') continue;
      let comm = '';
      try { comm = File.readAllText('/proc/self/task/' + tid + '/comm').trim(); } catch (_) {}
      out.push({ tid: tid, comm: comm });
    }
    fClose(dir);
    return out;
  },

  /** What Frida's own API admits to, for comparison with procTasks(). */
  fridaVisibleThreads() {
    return Process.enumerateThreads().map((t) => ({ tid: '' + t.id, comm: t.name || '' }));
  },

  /** Rename a thread by writing its own /proc comm node. */
  renameThread(tid, newName) {
    try {
      const f = new File('/proc/self/task/' + tid + '/comm', 'w');
      f.write(newName.substring(0, 15));
      f.flush();
      f.close();
      return true;
    } catch (e) {
      return false;
    }
  },

  /**
   * Run cb once every named class is loadable.
   *
   * This matters more than it looks. With `frida -f` the script is injected
   * before the app's own classes exist, so a bare Java.use() at load time
   * throws and the whole bypass silently does nothing - which looks exactly
   * like "the RASP beat me". Poll instead.
   */
  whenClass(names, cb, tries, intervalMs) {
    const want = Array.isArray(names) ? names : [names];
    let left = tries || 120;
    const tick = function () {
      let ready = true;
      Java.perform(function () {
        for (const n of want) {
          try { Java.use(n); } catch (e) { ready = false; break; }
        }
      });
      if (ready) { Java.perform(function () { cb(); }); return; }
      if (--left <= 0) { L.bad('gave up waiting for: ' + want.join(', ')); return; }
      setTimeout(tick, intervalMs || 100);
    };
    tick();
  },

  /** Pretty hexdump of n bytes at p, guarded. */
  peek(p, n) {
    try { return hexdump(ptr(p), { length: n || 32, ansi: false }); }
    catch (e) { return '<unreadable ' + e + '>'; }
  },

  /**
   * Executable mappings with no real file behind them.
   *
   * Same caveat as procTasks(): Process.enumerateRanges() is CLOAKED, so the
   * frida agent's own memfd image is filtered out of the result. Use
   * mapsRanges() to see what the detector sees.
   */
  suspiciousRanges() {
    return Process.enumerateRanges('r-x').filter((r) =>
      !r.file || r.file.path.indexOf('/memfd:') === 0 || r.file.path.indexOf('(deleted)') !== -1);
  },

  /** /proc/self/maps as the kernel reports it - nothing cloaked. */
  mapsRanges() {
    let text = '';
    try { text = File.readAllText('/proc/self/maps'); } catch (e) { return []; }
    return text.split('\n').filter(Boolean).map(function (line) {
      const m = line.match(/^([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+\S+\s+\S+\s*(.*)$/);
      if (!m) return null;
      return { start: m[1], end: m[2], perms: m[3], path: m[4] || '' };
    }).filter(Boolean);
  },
};

globalThis.L = L;
/* So bundled agents can use the familiar global. Under the Python bindings no
 * `Java` global exists and this is a plain assignment, but the frida CLI DOES
 * bundle the bridges and defines `Java` as a getter with no setter, so the
 * same line throws "TypeError: no setter for property" there and takes the
 * whole agent down before it prints anything. Guard it. */
try { globalThis.Java = Java; } catch (e) { /* CLI already provides it */ }
export default L;
export { Java };
