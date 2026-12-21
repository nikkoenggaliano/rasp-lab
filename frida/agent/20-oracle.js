/*
 * app20 Oracle - read what it already wrote before you reverse anything.
 *
 * The first half of this script hooks NOTHING. It reads a file. That is the
 * point, and it is the cheapest thing in this whole article.
 *
 * The second half closes whichever check the file named, so the NEXT launch
 * names the one behind it. Two launches, two names, and the order of a
 * product's checks falls out without reading a single instruction.
 */
const PKG = 'id.nikko.rasplab.oracle';
const DIR = '/data/data/' + PKG + '/files/.reports';

function readLatest() {
    // frida 17 has no Dir, and the product keeps a rolling copy at a fixed
    // name anyway, because support asks for "the last one" and nobody wants
    // to explain which pid to look for.
    const path = DIR + '/latest.txt';
    try { return { path: path, body: File.readAllText(path) }; }
    catch (e) { return null; }
}

function show(rep) {
    console.log('[*] ' + rep.path);
    rep.body.split('|*|').forEach(function (kv) {
        if (!kv.trim()) return;
        const i = kv.indexOf('$%^');
        if (i < 0) { console.log('      ' + kv); return; }
        console.log('      ' + kv.slice(0, i).padEnd(20) + kv.slice(i + 3));
    });
}

// --- close whatever it named, so the next launch names the next one --------
let fake = null;
function sanitiseMaps() {
    const dst = '/data/data/' + PKG + '/cache/.m';
    // __open_2 matters. With _FORTIFY_SOURCE on, bionic routes a two-argument
    // open() through it, so a filter on open and openat alone arms cleanly and
    // never fires, which is the most expensive kind of wrong.
    const targets = ['open', 'openat', '__open_2'].map(function (n) {
        try { return { n: n, p: Module.getGlobalExportByName(n) }; } catch (e) { return null; }
    }).filter(Boolean);
    targets.forEach(function (t) {
        const idx = (t.n === 'open' || t.n === '__open_2') ? 0 : 1;
        Interceptor.attach(t.p, {
            onEnter(a) {
                let s = null;
                try { s = a[idx].readUtf8String(); } catch (e) { return; }
                if (s !== '/proc/self/maps') return;
                if (fake === null) fake = build(dst);
                if (fake) a[idx] = Memory.allocUtf8String(fake);
            },
        });
    });
    console.log('[+] MEMORY_ANON_EXEC closed, the next launch will name the one behind it');
}

function build(dst) {
    try {
        const f = new File('/proc/self/maps', 'r');
        let out = '', line;
        while ((line = f.readLine()) !== null && line.length) {
            const m = /^[0-9a-f]+-[0-9a-f]+ (....) \S+ \S+ (\S+)\s*(.*)$/.exec(line);
            if (m && m[1][2] === 'x' && m[1][3] === 'p' &&
                (m[2] === '0' || m[2] === '00:00') && !m[3].trim()) continue;
            out += line;
        }
        f.close();
        const o = new File(dst, 'w'); o.write(out); o.close();
        return dst;
    } catch (e) { console.log('[-] ' + e.message); return null; }
}

function renameThreads() {
    // prctl(PR_SET_NAME) on our own threads is not reachable from here for
    // threads frida already started, so do the next best thing and make the
    // check's read return something boring.
    // __open_2 matters. With _FORTIFY_SOURCE on, bionic routes a two-argument
    // open() through it, so a filter on open and openat alone arms cleanly and
    // never fires, which is the most expensive kind of wrong.
    const targets = ['open', 'openat', '__open_2'].map(function (n) {
        try { return { n: n, p: Module.getGlobalExportByName(n) }; } catch (e) { return null; }
    }).filter(Boolean);
    const clean = '/data/data/' + PKG + '/cache/.c';
    let made = false;
    targets.forEach(function (t) {
        const idx = (t.n === 'open' || t.n === '__open_2') ? 0 : 1;
        Interceptor.attach(t.p, {
            onEnter(a) {
                let s = null;
                try { s = a[idx].readUtf8String(); } catch (e) { return; }
                if (!s || s.indexOf('/proc/self/task/') !== 0 || s.indexOf('/comm') < 0) return;
                if (!made) {
                    try { const f = new File(clean, 'w'); f.write('Binder:1_1\n'); f.close(); made = true; }
                    catch (e) { return; }
                }
                a[idx] = Memory.allocUtf8String(clean);
            },
        });
    });
    console.log('[+] THREAD_NAME_KNOWN closed too');
}

// Everything above is armed at t=0, before the app's library has loaded.
console.log('\n--- what the last launch already told us, with no hooks at all ---');
const prev = readLatest();
if (prev) { show(prev); } else { console.log('[*] no report yet, this is the first launch'); }

console.log('\n--- closing ONLY what it named ---');
// Only the one it named, on purpose. Closing everything you can think of at
// once gets you to ALLOWED faster and teaches you nothing about the order,
// and the order is what you are actually buying with these launches.
const SEEN = '/data/data/' + PKG + '/cache/.seen';
const named = prev ? (/FIRST_FAILED_CHECK\$%\^([A-Z_]+)/.exec(prev.body) || [])[1] : null;

// Carry the earlier names forward. Closing only the newest one is the trap
// here: the process restarts clean every launch, so last launch's fix is gone
// and the check it closed trips again. The report then names the SAME thing
// twice and it reads like your work came undone. It did, you just did not
// write it down.
let seen = [];
try { seen = File.readAllText(SEEN).split(',').filter(Boolean); } catch (e) { /* first run */ }
if (named && seen.indexOf(named) < 0) seen.push(named);
try { const f = new File(SEEN, 'w'); f.write(seen.join(',')); f.close(); } catch (e) { /* ignore */ }

if (!seen.length) {
    console.log('[*] nothing named yet, either the first launch or it already says ALLOWED');
} else {
    console.log('[*] closing everything named so far: ' + seen.join(', '));
    seen.forEach(function (n) {
        if (n === 'MEMORY_ANON_EXEC') sanitiseMaps();
        else if (n === 'THREAD_NAME_KNOWN') renameThreads();
        else console.log('[*] ' + n + ' is not closed by this script yet');
    });
}
console.log('[*] run it again and read the file, it will name the next one or say ALLOWED');
