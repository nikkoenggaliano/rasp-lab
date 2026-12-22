/*
 * 15-devguard.js - APP 15. Berbohong soal "USB debugging mati" di tiga lapis.
 *
 * Skenarionya persis yang kamu tanyakan: kabel USB SUDAH tersambung, adb SUDAH
 * jalan, dan app harus percaya kalau semuanya mati.
 *
 * Masalahnya, satu pertanyaan ditanya tiga kali lewat jalur berbeda, dan app
 * membandingkan jawabannya. Bohong setengah-setengah justru lebih kelihatan
 * daripada tidak bohong sama sekali.
 *
 * Jalankan dengan STAGE=1..3 untuk melihat eskalasinya:
 *
 *   stage 1  bohong di L1 (Settings.Global) saja
 *            -> dev.java.* PASS, tapi dev.diverge HIT. Lebih buruk dari diam.
 *   stage 2  bohong di L1 + L2 (KEDUA entry point libc)
 *            -> L3 masih jujur, dev.diverge tetap HIT.
 *   stage 3  stage 2 + patch token di .rodata supaya L2/L3 mencari string lain
 *            -> ketiganya "bersih" dan konsisten... tapi .rodata ada di dalam
 *               segmen PF_X, jadi int.self.seg menangkapnya.
 *
 * Kesimpulannya ada di bawah: dari dalam proses, lapis ketiga tidak bisa
 * dibohongi tanpa meninggalkan jejak. Yang benar-benar bekerja ada di luar.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const STAGE = 3;
const MODULE = 'libdevguard.so';
const HIDE_KEYS = ['adb_enabled', 'development_settings_enabled', 'adb_wifi_enabled'];
const PROP_LIES = {
  'init.svc.adbd': 'stopped',
  'sys.usb.config': 'mtp',
  'persist.sys.usb.config': 'mtp',
};

// ---------------------------------------------------------------------------
// L1 — Settings.Global. Nilainya ada di ArrayMap di heap kita sendiri, jadi
// ini bukan IPC: 200 baca = 1124ns/baca. Hook method-nya cukup.
// ---------------------------------------------------------------------------
function lieL1() {
  L.whenClass(['android.provider.Settings$Global'], function () {
    const G = Java.use('android.provider.Settings$Global');
    G.getInt.overload('android.content.ContentResolver', 'java.lang.String', 'int')
      .implementation = function (cr, name, def) {
        if (HIDE_KEYS.indexOf(name) !== -1) { L.ok('L1 ' + name + ' -> 0'); return 0; }
        return this.getInt(cr, name, def);
      };
    G.getString.overload('android.content.ContentResolver', 'java.lang.String')
      .implementation = function (cr, name) {
        if (HIDE_KEYS.indexOf(name) !== -1) return '0';
        return this.getString(cr, name);
      };
    L.ok('stage>=1: Settings.Global dibohongi');
  });
}

// ---------------------------------------------------------------------------
// L2 — libc. DUA entry point, bukan satu. App sengaja memakai keduanya untuk
// pertanyaan yang sama, jadi hook salah satu saja langsung terlihat.
// ---------------------------------------------------------------------------
function lieL2() {
  const get = Module.findGlobalExportByName('__system_property_get');
  if (get) {
    Interceptor.attach(get, {
      onEnter(a) { this.key = a[0].isNull() ? '' : a[0].readCString(); this.buf = a[1]; },
      onLeave(ret) {
        const lie = PROP_LIES[this.key];
        if (lie === undefined) return;
        this.buf.writeUtf8String(lie);
        ret.replace(ptr(lie.length));
        L.ok('L2 __system_property_get("' + this.key + '") -> "' + lie + '"');
      },
    });
  }
  // entry point kedua: find + read_callback. Nilainya sampai ke app lewat
  // callback, jadi yang dibajak adalah argumen `value` milik callback itu.
  const readcb = Module.findGlobalExportByName('__system_property_read_callback');
  const find = Module.findGlobalExportByName('__system_property_find');
  const pending = {};
  if (find) {
    Interceptor.attach(find, {
      onEnter(a) { this.key = a[0].isNull() ? '' : a[0].readCString(); },
      onLeave(ret) { if (!ret.isNull() && PROP_LIES[this.key] !== undefined) pending[ret.toString()] = PROP_LIES[this.key]; },
    });
  }
  if (readcb) {
    Interceptor.attach(readcb, {
      onEnter(a) {
        const lie = pending[a[0].toString()];
        if (lie === undefined) return;
        const orig = new NativeFunction(a[1], 'void', ['pointer', 'pointer', 'pointer', 'uint32']);
        const shim = new NativeCallback(function (ck, name, value, serial) {
          orig(ck, name, Memory.allocUtf8String(lie), serial);
        }, 'void', ['pointer', 'pointer', 'pointer', 'uint32']);
        this.keep = shim;            // jangan sampai di-GC
        a[1] = shim;
        L.ok('L2b read_callback -> "' + lie + '"');
      },
    });
  }
  L.ok('stage>=2: kedua entry point property libc dibohongi');
}

// ---------------------------------------------------------------------------
// L3 — area property di-mmap dan diparse sendiri oleh app, lewat svc mentah.
// Tidak ada fungsi libc di jalur ini, jadi Interceptor tidak punya tempat.
// Satu-satunya titik serang dari dalam proses: ubah APA yang dicari app.
// ---------------------------------------------------------------------------
function patchToken() {
  const mod = Process.findModuleByName(MODULE);
  if (!mod) { L.bad(MODULE + ' belum dimuat'); return false; }

  /*
   * Catatan penting, dan ini temuan yang tidak kami duga.
   *
   * Token deteksi disimpan ter-XOR (tools/mktokens.py) justru supaya
   * `strings libdevguard.so | grep adb` tidak menghasilkan apa-apa. Untuk
   * token PANJANG itu berhasil: "sys.usb.config" dan "init.svc.adbd" memang
   * tidak ada sebagai plaintext di binary.
   *
   * Tapi untuk token PENDEK, clang -Os melipat rl_deobf() saat kompilasi.
   * Hasilnya "adb" dan "running" tersimpan apa adanya di .rodata:
   *
   *     plaintext "adb"      -> offset 0x708
   *     plaintext "running"  -> offset 0x768
   *     bentuk ter-XOR-nya   -> tidak ada sama sekali
   *
   * Jadi obfuscation-nya gagal tanpa suara, dan yang harus dipatch justru
   * plaintext-nya. Pelajarannya untuk sisi bertahan: periksa binary hasil
   * build, jangan percaya bahwa obfuscator kamu selamat dari optimizer.
   */
  const targets = [
    { plain: 'adb',     repl: [0x7a, 0x7a, 0x7a] },        // "zzz": sama panjang, tak pernah cocok
    { plain: 'running', repl: [0x7a,0x7a,0x7a,0x7a,0x7a,0x7a,0x7a] },
  ];
  let patched = 0;
  targets.forEach(function (t) {
    const pat = Array.from(t.plain).map(c => ('0' + c.charCodeAt(0).toString(16)).slice(-2)).join(' ') + ' 00';
    mod.enumerateRanges('r--').forEach(function (r) {
      let hits = [];
      try { hits = Memory.scanSync(r.base, r.size, pat); } catch (e) { return; }
      hits.forEach(function (h) {
        try {
          Memory.protect(h.address, 16, 'rw-');
          h.address.writeByteArray(t.repl);
          patched++;
          L.ok('patch "' + t.plain + '" di ' + h.address + ' -> "zzz..."');
        } catch (e) { L.bad('gagal patch di ' + h.address + ': ' + e); }
      });
    });
  });
  if (!patched) { L.bad('tidak ada token yang bisa dipatch'); return false; }
  L.ok('stage 3: ' + patched + ' token dipatch — L2/L3 sekarang mencari string yang tidak ada');
  return true;
}

// ---------------------------------------------------------------------------
setTimeout(function () {
  L.log('STAGE = ' + STAGE);
  if (STAGE >= 1) lieL1();
  if (STAGE >= 2) lieL2();
  if (STAGE >= 3) patchToken();

  // Hook terpasang SETELAH scan pertama. Tanpa ini, yang tampil di layar masih
  // laporan lama dan kamu akan mengira hook-nya gagal.
  setTimeout(function () {
    Java.perform(function () {
      Java.choose('id.nikko.rasplab.devguard.MainActivity', {
        onMatch(inst) {
          // scan() menyentuh view, jadi WAJIB di main thread. Dipanggil dari
          // thread frida akan melempar CalledFromWrongThreadException.
          Java.scheduleOnMainThread(function () {
            try { inst.scan(); L.ok('memaksa rescan supaya hook terlihat'); }
            catch (e) { L.bad('gagal memanggil scan(): ' + e); }
          });
        },
        onComplete() {},
      });
    });
  }, 2000);

  setTimeout(function () {
    L.log('');
    L.log('Yang akan kamu lihat di layar app:');
    L.log('  stage 1 -> dev.java.* PASS, dev.diverge HIT  ("Settings bilang mati tapi adbd jalan")');
    L.log('  stage 2 -> L3 masih jujur, dev.diverge tetap HIT');
    L.log('  stage 3 -> ketiganya konsisten, TAPI int.self.seg HIT');
    L.log('             (.rodata ada di dalam PT_LOAD ber-flag PF_X, ikut di-diff)');
    L.log('');
    L.log('Yang benar-benar bekerja, semuanya DI LUAR proses:');
    L.log('  1. ubah property-nya sungguhan (butuh root):');
    L.log('       adb shell su -c "setprop sys.usb.config mtp"');
    L.log('     -> L2 dan L3 jujur-jujur bersih. Harganya: koneksi USB adb kamu putus.');
    L.log('  2. pindah ke adb over TCP dulu, lalu cabut USB:');
    L.log('       adb tcpip 5555 && adb connect <ip>:5555');
    L.log('     -> sys.usb.config bersih, TAPI init.svc.adbd tetap "running",');
    L.log('        jadi L2 masih menangkapnya. Setengah jalan saja.');
    L.log('  3. patch libdevguard.so di APK, resign, install ulang');
    L.log('     -> int.self.seg membandingkan memori dengan file di disk, dan file');
    L.log('        itu ikut berubah, jadi diff-nya nol. Ini yang benar-benar lolos.');
    L.log('  4. modul kernel (KernelSU) yang memalsukan isi area property');
    L.log('     -> tidak ada satupun dari ketiga lapis yang bisa melihatnya.');
  }, 2500);
}, 1200);
