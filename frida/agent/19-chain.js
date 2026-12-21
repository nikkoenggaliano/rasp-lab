/*
 * app19 Chain - closing five kill spellings, one at a time.
 *
 * This script does in one pass what actually takes six launches, and the
 * comments say which launch taught which line. That ordering is the real
 * content. Read bottom-up if you want the discovery order rather than the
 * finished answer.
 *
 * Launch 1  armed it, dead in ~1.2 s, logcat says stage 1.
 * Launch 2  closed alarm(), dead again at about the same moment. It reads like
 *           the fix did not take. It did, logcat now says stage 2.
 * Launch 3  closed raise(), dead again, stage 3, and this time Interceptor on
 *           kill/raise/abort/pthread_kill sees nothing at all, because stage 3
 *           is a raw svc. The signal is still SIGTERM though, so stop handling
 *           the CALL and start handling the SIGNAL.
 * Launch 4  SIGTERM ignored, dead again, stage 4, and now it is not a signal
 *           at all, so every bit of sigaction work is irrelevant. libc _exit.
 * Launch 5  closed _exit, dead again, stage 5, exit_group by raw svc. Nothing
 *           to hook. Patch the instruction.
 * Launch 6  alive.
 */
import Java from 'frida-java-bridge';

const PKG = 'id.nikko.rasplab.chain';
const closed = [];

function stage1_alarm() {
    // alarm(1) with SIGALRM back at SIG_DFL. Nothing calls kill(), the kernel
    // sends the signal on a timer, so every hook on the kill family is blind.
    const alarm = Module.getGlobalExportByName('alarm');
    Interceptor.replace(alarm, new NativeCallback(function (sec) {
        console.log('[1] alarm(' + sec + ') swallowed');
        return 0;
    }, 'uint', ['uint']));
    closed.push('alarm()');
}

function stage2_raise() {
    // The classic. This is the one every article shows, and it is exactly one
    // fifth of this app.
    const raise_ = Module.getGlobalExportByName('raise');
    Interceptor.replace(raise_, new NativeCallback(function (sig) {
        console.log('[2] raise(' + sig + ') swallowed');
        return 0;
    }, 'int', ['int']));
    closed.push('raise()');
}

function stage3_ignore_sigterm() {
    // tgkill(SIGTERM) by raw svc. There is no libc frame, so stop trying to
    // catch the call and catch the signal instead. SIGTERM is catchable, which
    // is the only reason this works, and stage 4 is about to make that point.
    const signal_ = new NativeFunction(
        Module.getGlobalExportByName('signal'), 'pointer', ['int', 'pointer']);
    signal_(15 /*SIGTERM*/, ptr(1) /*SIG_IGN*/);
    console.log('[3] SIGTERM set to SIG_IGN, the raw svc now lands on nothing');
    closed.push('SIGTERM ignored');
}

function stage4_exit() {
    // Not a signal. Every line above is irrelevant to this one.
    // bionic aliases some of these to the SAME address, so replacing all three
    // by name throws "already replaced this function" on the second one and
    // takes the rest of the script with it. Deduplicate by address.
    const seen = {};
    ['_exit', '_Exit', 'exit'].forEach(function (n) {
        let p = null;
        try { p = Module.getGlobalExportByName(n); } catch (e) { return; }
        const k = p.toString();
        if (seen[k]) { console.log('[4] ' + n + ' is the same address as ' + seen[k]); return; }
        seen[k] = n;
        try {
            Interceptor.replace(p, new NativeCallback(function () {
                console.log('[4] ' + n + '() swallowed');
            }, 'void', ['int']));
            closed.push(n + '()');
        } catch (e) {
            console.log('[4] ' + n + ': ' + e.message);
        }
    });
}

function stage5_patch_svc() {
    // exit_group by raw svc. No symbol, no libc frame, nothing to replace.
    // So find the instruction and take it out.
    //
    // The first version of this looked for  mov X8, #94  and found nothing,
    // because clang emits the 32-bit form  mov W8, #94  =  0x52800bc8, and
    // little-endian that is  c8 0b 80 52. Then six  mov xN, xzr  for the
    // unused arguments, THEN the svc. So match the immediate, not the pair.
    //
    //   52800bc8   mov w8, #0x5e
    //   aa1f03e1   mov x1, xzr        (x2..x5 follow)
    //   d4000001   svc #0
    //   d65f03c0   ret
    const m = Process.findModuleByName('libchain.so');
    if (!m) { console.log('[5] libchain.so not mapped'); return; }
    const pattern = 'c8 0b 80 52 e1 03 1f aa';
    // Scan the executable ranges only. Scanning m.base..m.base+m.size walks
    // straight into the gap the loader leaves between segments and throws an
    // access violation, which then eats the rest of the script.
    let hits = [];
    m.enumerateRanges('r-x').forEach(function (r) {
        try { hits = hits.concat(Memory.scanSync(r.base, r.size, pattern)); }
        catch (e) { /* this range moved under us, next */ }
    });
    if (!hits.length) {
        console.log('[5] pattern not found, the compiler spelled it differently');
        return;
    }
    hits.forEach(function (h) {
        // Just return from the thunk. Writing ret over the first instruction
        // is simpler than finding the svc six instructions later, and it has
        // the same effect, the caller gets control back and the chain goes on.
        Memory.patchCode(h.address, 4, function (p) {
            p.writeByteArray([0xc0, 0x03, 0x5f, 0xd6]);   // ret
        });
        console.log('[5] exit_group thunk at ' + h.address + ' now returns instead');
    });
    closed.push('exit_group svc patched');
}

setTimeout(function () {
    console.log('\n--- closing the chain, in the order it was discovered ---');
    try { stage1_alarm(); } catch (e) { console.log('[!] stage1_alarm: ' + e.message); }
    try { stage2_raise(); } catch (e) { console.log('[!] stage2_raise: ' + e.message); }
    try { stage3_ignore_sigterm(); } catch (e) { console.log('[!] stage3_ignore_sigterm: ' + e.message); }
    stage4_exit();
    try { stage5_patch_svc(); } catch (e) { console.log('[!] stage5_patch_svc: ' + e.message); }
    console.log('[+] closed: ' + closed.join(', '));
    console.log('[*] now arm it. Five stages will fire and none of them will land.');

    Java.perform(function () {
        try {
            const N = Java.use(PKG + '.Native');
            console.log('[+] arming from the agent so you do not have to reach for the phone');
            N.arm(1);
        } catch (e) {
            console.log('[-] could not arm from here: ' + e.message + ', press ARM yourself');
        }
    });
}, 1200);
