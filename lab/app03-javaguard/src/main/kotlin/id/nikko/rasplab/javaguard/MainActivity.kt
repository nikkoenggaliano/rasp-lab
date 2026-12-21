package id.nikko.rasplab.javaguard

import android.os.Debug
import com.scottyab.rootbeer.RootBeer
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict
import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.net.InetSocketAddress
import java.net.Socket

/**
 * APP 03 — JavaGuard.
 *
 * Every detector here lives in the managed (ART) world: java.io, java.net,
 * android.os.Debug and RootBeer. Nothing is native. This is the control group:
 * it exists so the write-up can show that a managed-layer RASP is one
 * Java.use() away from being neutralised, and to give an agent a place to
 * practise before touching the native modules.
 */
class MainActivity : LabActivity() {

    override val labId = "app03"
    override val labTitle = "JavaGuard"
    override val labSubtitle = "RootBeer + managed-layer anti-Frida. Everything is reachable from Java.use()."
    override val labLayer = "ART / managed code only"

    override fun labNotes() = listOf(
        "no native library at all - zero libs loaded by this app",
        "flag gate is a pure Kotlin boolean (hook revealFlag or the probes)",
        "detectors: 15",
    )

    // ------------------------------------------------------------------
    // signature tables
    // ------------------------------------------------------------------
    private val fridaMapTokens = arrayOf(
        "frida", "gum-js-loop", "gmain", "linjector", "re.frida.server",
        "frida-agent", "frida-gadget", "gadget", "LIBFRIDA", "frida:rpc",
    )

    private val fridaThreadNames = arrayOf(
        "gmain", "gdbus", "gum-js-loop", "pool-frida", "frida-main-loop",
        "pool-spawner", "gum-modify-thread-worker", "frida-eternal-agent",
    )

    private val instrumentationClasses = arrayOf(
        "de.robv.android.xposed.XposedBridge",
        "de.robv.android.xposed.XposedHelpers",
        "com.saurik.substrate.MS",
        "org.lsposed.lspd.core.Main",
        "re.frida.Frida",
    )

    private val fridaArtifactPaths = arrayOf(
        "/data/local/tmp/frida-server",
        "/data/local/tmp/re.frida.server",
        "/data/local/tmp/frida-agent-64.so",
        "/data/local/tmp/frida-gadget.so",
        "/data/local/tmp/frida",
        "/data/local/tmp/firda",
        "/sdcard/frida-server",
    )

    private val fridaPorts = intArrayOf(27042, 27043, 27044, 27045)

    /**
     * Thread count at the end of the PREVIOUS scan.
     *
     * A count taken at class-init is useless: the app itself climbs from ~12 to
     * ~32 threads while it starts up, so any sane threshold is either noise or
     * blind. Comparing consecutive scans is the honest version of the
     * technique - it cannot see an attach that happened before the app
     * launched, and the write-up says so.
     */
    private var prevThreads: Int = -1

    // ------------------------------------------------------------------
    override fun runProbes(): List<ProbeResult> {
        val out = ArrayList<ProbeResult>(16)
        fun add(id: String, name: String, bit: Int, body: () -> Pair<Boolean, String>) {
            val t0 = System.nanoTime()
            val r = try {
                val (hit, detail) = body()
                ProbeResult(id, name, if (hit) Verdict.DETECTED else Verdict.CLEAN, detail, bit)
            } catch (t: Throwable) {
                ProbeResult(id, name, Verdict.ERROR, t.javaClass.simpleName + ": " + t.message, bit)
            }
            out.add(r.copy(micros = (System.nanoTime() - t0) / 1000))
        }

        val rb = RootBeer(this)

        add("rootbeer.full", "RootBeer.isRooted()", 0) {
            val hit = rb.isRooted
            hit to "isRooted=$hit  (KernelSU hides from most of these)"
        }

        add("rootbeer.breakdown", "RootBeer individual checks", 1) {
            val checks = linkedMapOf(
                "detectRootManagementApps" to rb.detectRootManagementApps(),
                "detectPotentiallyDangerousApps" to rb.detectPotentiallyDangerousApps(),
                "detectTestKeys" to rb.detectTestKeys(),
                "checkForBusyBoxBinary" to rb.checkForBusyBoxBinary(),
                "checkForSuBinary" to rb.checkForSuBinary(),
                "checkSuExists" to rb.checkSuExists(),
                "checkForRWPaths" to rb.checkForRWPaths(),
                "checkForDangerousProps" to rb.checkForDangerousProps(),
                "checkForRootNative" to rb.checkForRootNative(),
                "detectRootCloakingApps" to rb.detectRootCloakingApps(),
            )
            val firing = checks.filterValues { it }.keys
            firing.isNotEmpty() to (if (firing.isEmpty()) "all 10 sub-checks clean" else "firing: " + firing.joinToString(", "))
        }

        add("java.port.direct", "TCP connect 127.0.0.1:27042", 2) {
            val open = fridaPorts.filter { tcpOpen("127.0.0.1", it, 120) }
            open.isNotEmpty() to (if (open.isEmpty()) "27042-27045 all refused" else "open: $open")
        }

        add("java.port.dbus", "frida D-Bus AUTH handshake", 3) {
            var found = ""
            for (p in fridaPorts) {
                val r = dbusProbe("127.0.0.1", p)
                if (r != null) { found = "port $p answered: $r"; break }
            }
            found.isNotEmpty() to (if (found.isEmpty()) "no D-Bus responder on 27042-27045" else found)
        }

        add("java.net.tcp", "/proc/net/tcp listening-port sweep", 4) {
            val hits = ArrayList<String>()
            for (f in arrayOf("/proc/net/tcp", "/proc/net/tcp6")) {
                val file = File(f)
                if (!file.canRead()) continue
                file.forEachLineSafe { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size > 3 && cols[3] == "0A") {
                        val port = cols[1].substringAfterLast(':').toIntOrNull(16) ?: return@forEachLineSafe
                        if (port in 27000..27100) hits.add("$f:$port")
                    }
                }
            }
            hits.isNotEmpty() to (if (hits.isEmpty()) "no listener in 27000-27100" else hits.joinToString(", "))
        }

        add("java.maps.token", "/proc/self/maps token scan", 5) {
            val hits = LinkedHashSet<String>()
            File("/proc/self/maps").forEachLineSafe { line ->
                val lower = line.lowercase()
                fridaMapTokens.forEach { tok -> if (lower.contains(tok.lowercase())) hits.add(tok) }
            }
            hits.isNotEmpty() to (if (hits.isEmpty()) "no frida token in maps" else "tokens: " + hits.joinToString(","))
        }

        add("java.maps.anon_exec", "private anonymous executable mappings", 6) {
            var count = 0
            val samples = ArrayList<String>()
            File("/proc/self/maps").forEachLineSafe { line ->
                val parts = line.trim().split(Regex("\\s+"), limit = 6)
                if (parts.size >= 5) {
                    val perms = parts[1]
                    val path = if (parts.size >= 6) parts[5].trim() else ""
                    val private = perms.length >= 4 && perms[3] == 'p'
                    val unbacked = path.isEmpty() || path.startsWith("[anon:") ||
                        path.startsWith("/memfd:") || path.endsWith("(deleted)")
                    // ART's own JIT caches are MAP_SHARED memfds -> excluded by `private`
                    if (perms.contains('x') && private && unbacked && !path.contains("memfd:jit")) {
                        count++
                        if (samples.size < 4) samples.add(parts[0] + " " + perms + " " + (if (path.isEmpty()) "<anon>" else path))
                    }
                }
            }
            // measured baseline on a clean Pixel 6a / API 35 process: 0
            (count > 0) to "private anon/memfd exec regions=" + count + "  " + samples.joinToString(" | ")
        }

        add("java.task.comm", "/proc/self/task/*/comm scan", 7) {
            val hits = ArrayList<String>()
            val tasks = File("/proc/self/task").listFiles() ?: emptyArray()
            tasks.forEach { t ->
                val comm = runCatching { File(t, "comm").readText().trim() }.getOrNull() ?: return@forEach
                fridaThreadNames.forEach { n -> if (comm == n || comm.startsWith(n)) hits.add("${t.name}=$comm") }
            }
            hits.isNotEmpty() to (if (hits.isEmpty()) "${tasks.size} threads, no known frida comm" else hits.joinToString(", "))
        }

        add("java.task.count", "thread-count growth since the previous scan", 8) {
            val now = (File("/proc/self/task").list()?.size) ?: 0
            val base = prevThreads
            prevThreads = now
            if (base < 0) {
                false to "first scan, threads=" + now + " (press rescan after attaching to see the delta)"
            } else {
                val delta = now - base
                // a frida attach drops ~5 helper threads into the target
                (delta >= 4) to "prev=" + base + " now=" + now + " delta=" + delta
            }
        }

        add("java.thread.api", "Thread.getAllStackTraces() names", 9) {
            val names = Thread.getAllStackTraces().keys.map { it.name }
            val hits = names.filter { n -> fridaThreadNames.any { n.contains(it) } }
            hits.isNotEmpty() to (if (hits.isEmpty()) "${names.size} ART threads clean" else hits.joinToString(", "))
        }

        add("java.tracerpid", "/proc/self/status TracerPid", 10) {
            var tracer = 0
            var line = ""
            File("/proc/self/status").forEachLineSafe { l ->
                if (l.startsWith("TracerPid:")) {
                    tracer = l.substringAfter(':').trim().toIntOrNull() ?: 0
                    line = l.trim()
                }
            }
            (tracer != 0) to (if (tracer == 0) "TracerPid: 0" else "$line -> tracer cmdline=" + readCmdline(tracer))
        }

        add("java.debugger", "android.os.Debug + JDWP", 11) {
            val connected = Debug.isDebuggerConnected()
            val waiting = Debug.waitingForDebugger()
            val jdwp = Thread.getAllStackTraces().keys.any { it.name.contains("JDWP") }
            (connected || waiting || jdwp) to "connected=$connected waiting=$waiting jdwpThread=$jdwp"
        }

        add("java.classes", "instrumentation classes on classpath", 12) {
            val hits = instrumentationClasses.filter { c -> runCatching { Class.forName(c, false, classLoader) }.isSuccess }
            hits.isNotEmpty() to (if (hits.isEmpty()) "no Xposed/Substrate/Frida classes" else hits.joinToString(", "))
        }

        add("java.artifacts", "frida artifacts on filesystem", 13) {
            val hits = fridaArtifactPaths.filter { runCatching { File(it).exists() }.getOrDefault(false) }
            hits.isNotEmpty() to (if (hits.isEmpty()) "none of ${fridaArtifactPaths.size} known paths readable" else hits.joinToString(", "))
        }

        add("java.stack", "own stack trace for injected frames", 14) {
            val st = Throwable().stackTrace
            val hits = st.filter { f ->
                val c = f.className.lowercase()
                c.contains("xposed") || c.contains("frida") || c.contains("substrate") || c.contains("lsposed")
            }
            hits.isNotEmpty() to (if (hits.isEmpty()) "depth=${st.size}, no injected frames" else hits.joinToString(", ") { it.className + "." + it.methodName })
        }

        return out
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------
    private inline fun File.forEachLineSafe(crossinline body: (String) -> Unit) {
        runCatching {
            BufferedReader(FileReader(this)).use { r ->
                while (true) { val l = r.readLine() ?: break; body(l) }
            }
        }
    }

    private fun tcpOpen(host: String, port: Int, timeoutMs: Int): Boolean = runCatching {
        Socket().use { s -> s.connect(InetSocketAddress(host, port), timeoutMs); true }
    }.getOrDefault(false)

    /**
     * frida-server speaks D-Bus over the TCP socket. A bare "\0AUTH\r\n" makes it
     * answer with "REJECTED ..." which is a far stronger signal than "port is open".
     */
    private fun dbusProbe(host: String, port: Int): String? = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), 150)
            s.soTimeout = 300
            s.getOutputStream().apply { write(byteArrayOf(0x00) + "AUTH\r\n".toByteArray()); flush() }
            val buf = ByteArray(64)
            val n = s.getInputStream().read(buf)
            if (n > 0) String(buf, 0, n).trim().take(48) else null
        }
    }.getOrNull()

    private fun readCmdline(pid: Int): String = runCatching {
        File("/proc/$pid/cmdline").readText().replace('\u0000', ' ').trim()
    }.getOrDefault("<unreadable>")
}
