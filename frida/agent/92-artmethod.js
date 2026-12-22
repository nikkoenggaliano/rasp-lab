/*
 * 92-artmethod.js - find natives that have no Java_* export.
 *
 * app10 binds its JNI with RegisterNatives from JNI_OnLoad, so the library
 * exports JNI_OnLoad and nothing else and enumerateExports() tells you
 * nothing. The binding still has to live somewhere, and that somewhere is
 * ArtMethod: a jmethodID IS an ArtMethod*, and for a registered native the
 * function pointer sits in data_ at +0x10.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const CLASS = 'id/nikko/rasplab/dexcrypt/Native';
const METHODS = [
  ['scan',         '()Ljava/lang/String;'],
  ['flag',         '()Ljava/lang/String;'],
  ['gate',         '()J'],
  ['unpack',       '(Landroid/content/res/AssetManager;)[B'],
  ['unpackStatus', '(Landroid/content/res/AssetManager;)Ljava/lang/String;'],
];

const ACC_NATIVE = 0x0100;

setTimeout(function () {
  Java.perform(function () {
    const env = Java.vm.getEnv();
    /* env.findClass() goes through the SYSTEM loader, which cannot see an app
     * class at all - it answers ClassNotFoundException. Go through the bridge,
     * which already holds the app's own loader, and take the jclass from the
     * java.lang.Class object it hands back. */
    const wrapper = Java.use(CLASS.replace(/\//g, '.'));
    const cls = wrapper.class.$h;

    L.log('=== exports of libunpack.so ===');
    const mod = Process.findModuleByName('libunpack.so');
    const exp = mod ? mod.enumerateExports() : [];
    L.log('    ' + (exp.length ? exp.map((e) => e.name).join(', ') : 'none'));
    L.warn('    no Java_* symbol - enumerateExports() is a dead end here');

    L.log('=== the same methods, read out of ArtMethod ===');
    METHODS.forEach(function ([name, sig]) {
      /* Kotlin `object` members are INSTANCE methods on the singleton, not
       * static ones, so the id lives in the instance table. */
      let mid;
      try { mid = env.getMethodId(cls, name, sig); }
      catch (e) {
        try { mid = env.getStaticMethodId(cls, name, sig); }
        catch (e2) { L.bad(name + ': ' + e2.message); return; }
      }
      const flags = mid.add(0x04).readU32();
      const fn    = mid.add(0x10).readPointer();   // data_
      const owner = Process.findModuleByAddress(fn);
      L.ok(('Native.' + name).padEnd(20) +
           ' ArtMethod=' + mid +
           ' native=' + fn +
           ' in ' + (owner ? owner.name : '???') +
           (flags & ACC_NATIVE ? '  [kAccNative]' : '  [NOT native]'));
    });
  });
}, 2500);
