/*
 * app17 Packer - the three things a packed target changes about your workflow.
 *
 *   1. attribution. The module's code runs out of a private anonymous page it
 *      decrypted itself into, so testing a return address against the module's
 *      range answers "not ours" about the module's own code.
 *   2. static analysis. The bytes on disk at the body's offset are ciphertext,
 *      so a disassembler pointed at the shipped file reads nonsense.
 *   3. the loader. The app's real class is not in classes.dex. Java.use() asks
 *      the app's own loader and throws ClassNotFoundException on a class that
 *      is demonstrably loaded, because the packer built its own loader.
 */
import Java from 'frida-java-bridge';

function hr(t) { console.log('\n--- ' + t + ' ---'); }

function anonExec() {
    const out = [];
    Process.enumerateRanges('r-x').forEach(function (r) {
        if (r.file && r.file.path) return;          // file backed, not interesting
        out.push(r);
    });
    return out;
}

setTimeout(function () {

    // --- 1. where the module actually executes from ------------------------
    hr('attribution');
    const m = Process.findModuleByName('libpacker.so');
    if (m) {
        console.log('[*] libpacker.so   ' + m.base + ' .. ' + m.base.add(m.size) +
                    '  (' + m.size + ' bytes, file backed)');
    }
    let base = null;
    try {
        // getGlobalExportByName misses it: the module is built with
        // -fvisibility=hidden so only the JNI entry points are exported, and
        // they are not in the global namespace. Ask the module itself.
        const mod = Process.getModuleByName('libpacker.so');
        const fn = new NativeFunction(
            mod.getExportByName('Java_id_nikko_rasplab_packer_Native_base'),
            'int64', ['pointer', 'pointer']);
        base = ptr(fn(ptr(0), ptr(0)).toString());
        console.log('[*] announced base ' + base +
                    '  <- the module says so itself, the way a real packer logs it');
    } catch (e) {
        console.log('[-] could not read the announced base: ' + e.message);
    }
    if (base && m) {
        const inside = base.compare(m.base) >= 0 && base.compare(m.base.add(m.size)) < 0;
        console.log('[' + (inside ? '+' : '-') + '] module-range test on the body: ' +
                    (inside ? 'OURS' : 'NOT OURS') +
                    '   <- and the module is the only thing that put code there');
    }

    // --- 2. the shipped bytes are not the running bytes ---------------------
    hr('memory versus disk');
    if (base) {
        const running = base.readByteArray(12);
        console.log('[*] running body  ' +
            Array.from(new Uint8Array(running)).map(b => ('0' + b.toString(16)).slice(-2)).join(' '));
        console.log('[*] that decodes as  mov x8, #172 ; svc #0 ; ret');
        console.log('[*] the same twelve bytes in the shipped .so are ciphertext,');
        console.log('    split across .rodata as an 8-byte chunk plus a widened 4-byte tail,');
        console.log('    so a disassembler on the file disassembles nothing real.');
    }

    // --- 3. anon exec, which is what the app is actually detecting ----------
    hr('anon exec, both views');
    const ranges = anonExec();
    console.log('[*] Process.enumerateRanges("r-x") unbacked: ' + ranges.length);
    ranges.forEach(function (r) {
        const mine = base && r.base.compare(base) <= 0 && base.compare(r.base.add(r.size)) < 0;
        console.log('      ' + r.base + '  ' + ('        ' + r.size).slice(-9) + 'B  ' +
                    (mine ? '<- the app\'s own decrypted page' : ''));
    });
    console.log('[!] frida\'s own agent is in this list and cannot be taken out of it');
    console.log('    from inside the process, which is section 4 all over again.');

    // --- 4. the loader, which is the expensive lesson ------------------------
    hr('the loader');
    Java.perform(function () {
        const HIDDEN = 'id.nikko.rasplab.hidden.Vault';
        try {
            Java.use(HIDDEN);
            console.log('[+] Java.use("' + HIDDEN + '") resolved');
        } catch (e) {
            console.log('[-] Java.use("' + HIDDEN + '") -> ' + e.message.split('\n')[0]);
            console.log('    that is NOT the class being absent.');
        }
        let found = null;
        Java.enumerateClassLoadersSync().forEach(function (l) {
            try {
                if (l.findClass && l.findClass(HIDDEN) !== null) found = l;
            } catch (e) { /* this loader does not have it */ }
        });
        if (!found) {
            console.log('[-] no loader in the process admits to the class yet,');
            console.log('    press rescan in the app once and run this again.');
            return;
        }
        console.log('[+] the packer\'s loader: ' + found.$className);
        const F = Java.ClassFactory.get(found);
        const Vault = F.use(HIDDEN);
        console.log('[+] bound a ClassFactory to it, and now:');
        console.log('      ' + Vault.banner());
        console.log('      ' + Vault.reveal(0, 'from-frida'));
        console.log('[*] one line of ClassFactory, and every class the packer unsealed');
        console.log('    is as hookable as any class in the lab.');
    });

}, 1200);
