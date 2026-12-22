/*
 * app18 EarlyJNI - the three things that go wrong when the check runs early.
 *
 * Everything here is a measurement, not a claim. The app exposes Native.since()
 * which returns ms since its library loaded, so the agent can time its own
 * arrival against the check instead of guessing at it.
 */
import Java from 'frida-java-bridge';

const PKG = 'id.nikko.rasplab.earlyjni';
const NATIVE = PKG + '.Native';
let tScript = 0;

function hr(t) { console.log('\n--- ' + t + ' ---'); }

// --- 1. there is no Java_* symbol, which is the first surprise -------------
function exportsTest() {
    hr('what the library exports');
    const m = Process.findModuleByName('libearlyjni.so');
    if (!m) { console.log('[-] library not mapped yet'); return; }
    const exp = m.enumerateExports().filter(e => e.type === 'function');
    console.log('[*] libearlyjni.so exports ' + exp.length + ' function(s): ' +
                exp.map(e => e.name).join(', '));
    ['scan', 'flag', 'since'].forEach(function (n) {
        const sym = 'Java_id_nikko_rasplab_earlyjni_Native_' + n;
        console.log('[-] findExportByName("' + sym + '") -> ' +
                    (m.findExportByName(sym) === null ? 'null' : 'found'));
    });
    console.log('[*] RegisterNatives bound them, so the pointers live in ArtMethod,');
    console.log('    not in the symbol table. Section 9 is how you reach them.');
}

// --- 2. the ...V trap, measured rather than asserted -----------------------
let hitsV = 0, hitsVariadic = 0, lastVariadicMid = null, lastVMid = null;
function jniTrap() {
    hr('the ...V trap');
    const art = Process.findModuleByName('libart.so');
    if (!art) { console.log('[-] libart.so not found'); return; }
    // JNIEnv slot 114 = CallStaticObjectMethod (variadic)
    //                115 = CallStaticObjectMethodV
    const env = Java.vm.tryGetEnv();
    if (!env) { console.log('[-] no JNIEnv on this thread yet'); return; }
    const tbl = env.handle.readPointer();
    const variadic = tbl.add(114 * Process.pointerSize).readPointer();
    const vform    = tbl.add(115 * Process.pointerSize).readPointer();
    console.log('[*] CallStaticObjectMethod  (variadic) @ ' + variadic);
    console.log('[*] CallStaticObjectMethodV (the ...V) @ ' + vform);
    // Count them separately AND note which one carries the app's own call.
    // Naming the method needs ART internals, so just record the methodID the
    // app used and match on it, which is section 9 arriving two sections early.
    Interceptor.attach(variadic, { onEnter(a) { hitsVariadic++; lastVariadicMid = a[2]; } });
    Interceptor.attach(vform,    { onEnter(a) { hitsV++;        lastVMid = a[2]; } });
    console.log('[*] both are hooked now, and the counts below are the measurement.');
}

// --- 3. the timing, which is the whole section -----------------------------
function timing() {
    hr('timing');
    const t0 = Date.now();
    Java.perform(function () {
        const armed = Date.now();
        let since = -1;
        try {
            since = Java.use(NATIVE).since();
        } catch (e) {
            console.log('[-] could not ask the app: ' + e.message);
        }
        console.log('[*] script loaded at t+0, Java.perform usable ' +
                    (armed - tScript) + ' ms later');
        console.log('[*] the app says its library loaded ' + since +
                    ' ms ago, and the verdict was taken 1 ms after that');
        console.log('[!] so the deciding check finished roughly ' + (since - 1) +
                    ' ms before this line could run.');
        console.log('    A Java.use() hook on it arms cleanly and never fires,');
        console.log('    which reads exactly like "cannot be hooked" and is not.');

        // What DOES work: the verdict is read from the probe, so lie there.
        // Not because it is elegant, but because it is the only thing left
        // once the decision is already in a variable.
        const R = Java.use(NATIVE);
        R.scan.implementation = function () {
            const real = this.scan();
            hr('after the fact');
            console.log('[*] scan() returned ' + real.length + ' bytes of report');
            console.log('[*] variadic calls seen: ' + hitsVariadic +
                        '   ...V calls seen: ' + hitsV);
            console.log('    Both move, and that is the honest version of the trap.');
            console.log('    The ...V form is busy, ART uses it constantly for its own');
            console.log('    reflection, so a hook on it looks alive and feels like proof');
            console.log('    that you are on the path. You are on A path. The app\'s own');
            console.log('    getProperty went through the variadic, and your log fills up');
            console.log('    with somebody else\'s calls while the one you want never lands.');

            // The report is RS/US separated with a NUMERIC verdict field, so
            // the obvious string rewrite of "DETECTED" matches nothing at all
            // and silently does nothing. Field 2 of each record is the verdict,
            // 1 = detected, 0 = clean.
            const RS = '\x1e', US = '\x1f';
            const fixed = real.split(RS).map(function (rec) {
                const f = rec.split(US);
                if (f[0] === '\x01') { f[1] = '0000000000000000'; f[2] = '0000000000000000'; return f.join(US); }
                if (f.length > 2 && f[2] === '1') f[2] = '0';
                return f.join(US);
            }).join(RS);
            console.log('[+] rewrote the verdict field and zeroed the trailer');
            return fixed;
        };
        console.log('[+] hooked scan() instead, which is reporting and not deciding');
    });
}

// --- 4. the answer, installed at t=0 before the library even loads --------
//
// This is the part that matters. You are not late, you spawned first. The
// check happens 900 ms from now and it reads /proc/self/maps through libc, so
// put the filter in at script load and let the check walk into it.
//
// Nothing here is clever. It is just early, which is the only thing the check
// was counting on you not being.
let redirected = 0, fakePath = null;
function installEarly() {
    // bionic's open() is its own symbol that issues the openat syscall
    // directly, it does not route through the exported openat(). Hook both or
    // the filter arms, reports success and quietly does nothing, which is the
    // most expensive kind of wrong.
    const targets = ['open', 'openat', '__open_2'].map(function (n) {
        try { return { n: n, p: Module.getGlobalExportByName(n) }; }
        catch (e) { return null; }
    }).filter(Boolean);
    console.log('[*] filtering: ' + targets.map(t => t.n).join(', '));
    // Build the sanitised copy now, while nothing is watching.
    const tmp = '/data/data/' + PKG + '/cache/.m';
    try {
        const src = new File('/proc/self/maps', 'r');
        src.close();
    } catch (e) { /* fine */ }
    targets.forEach(function (t) {
        // open(path, ...) puts the path in arg0, openat(dirfd, path, ...) in arg1.
        const idx = (t.n === 'open' || t.n === '__open_2') ? 0 : 1;
        Interceptor.attach(t.p, {
            onEnter(a) {
                let p = null;
                try { p = a[idx].readUtf8String(); } catch (e) { return; }
                if (p !== '/proc/self/maps') return;
                if (fakePath === null) fakePath = writeSanitised(tmp);
                if (fakePath === null) return;
                a[idx] = Memory.allocUtf8String(fakePath);
                redirected++;
            },
        });
    });
    console.log('[+] filter armed at t=0, ' +
                'the check that will read maps has not been loaded yet');
}

function writeSanitised(dst) {
    try {
        const lines = new File('/proc/self/maps', 'r');
        let out = '', line;
        while ((line = lines.readLine()) !== null && line.length) {
            // Drop private executable mappings with no file behind them. That
            // is exactly the set the check counts, and exactly the set our
            // agent lives in.
            const m = /^[0-9a-f]+-[0-9a-f]+ (....) \S+ \S+ (\S+)\s*(.*)$/.exec(line);
            if (m && m[1][2] === 'x' && m[1][3] === 'p' && (m[2] === '0' || m[2] === '00:00')
                  && !m[3].trim()) continue;
            out += line;
        }
        lines.close();
        const f = new File(dst, 'w');
        f.write(out);
        f.close();
        return dst;
    } catch (e) {
        console.log('[-] could not write the sanitised copy: ' + e.message);
        return null;
    }
}

installEarly();

setTimeout(function () {
    tScript = Date.now();
    exportsTest();
    jniTrap();
    timing();
}, 900);
