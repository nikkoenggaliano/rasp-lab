package id.nikko.rasplab.fortress

import android.content.Intent
import android.os.Handler
import android.os.Looper
import dalvik.system.InMemoryDexClassLoader
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict
import java.io.File
import java.nio.ByteBuffer

/**
 * APP 11 - Fortress.
 *
 * Every technique in the lab in one process, plus one that cannot exist in a
 * single process: a watcher in :guard that reads this process from outside.
 *
 * The flag is the DEX payload's, and the payload's key is
 * `main.gate | guard.gate`. An agent that owns :main can forge every row on
 * this screen and still not produce the key, because the guard's bits were
 * contributed by a process it never touched.
 */
class MainActivity : LabActivity() {

    override val labId = "app11"
    override val labTitle = "Fortress"
    override val labSubtitle =
        "All of it: .init_array baseline, ptrace guard, svc divergence, integrity, a second process, and a crypto gate."
    override val labLayer = "native · 2 processes · packed"

    override fun labNotes() = listOf(
        "the key is main.gate | guard.gate - one process is no longer enough",
        ":guard has no Activity and no exported component; go and find it",
        "continuous re-scan every 2s, so a late attach shows up on its own",
    )

    private val ticker = Handler(Looper.getMainLooper())
    private var hiddenLoader: InMemoryDexClassLoader? = null
    private var hiddenBanner = "not loaded"
    private val tick = object : Runnable {
        override fun run() { scan(); ticker.postDelayed(this, 2000) }
    }

    /**
     * Field initialiser: runs during construction, i.e. before LabActivity's
     * onCreate fires the first scan. Any guard report older than this belongs
     * to a previous launch and is not evidence about this process.
     */
    private val activityBornAt = System.currentTimeMillis()
    private var guardStartedAt = 0L

    override fun onResume() {
        super.onResume()
        // A report left over from a previous launch is worse than no report:
        // it is a verdict about a process that no longer exists.
        runCatching { File(filesDir, GuardService.GUARD_REPORT).delete() }
        guardStartedAt = System.currentTimeMillis()
        // let :guard read /proc/<us>. This is a real weakening and the
        // write-up calls it out: PR_SET_DUMPABLE(1) also lets any other
        // same-uid process read this one.
        Native.allowGuard()
        startService(
            Intent(this, GuardService::class.java)
                .putExtra("targetPid", android.os.Process.myPid())
                .putExtra("expectTracer", Native.guardPid())
        )
        ticker.postDelayed(tick, 2000)
    }

    private companion object { const val GUARD_GRACE_MS = 9000L }

    override fun onPause() { ticker.removeCallbacks(tick); super.onPause() }

    /** Pull the guard's latest file and hand its gate back to native. */
    private fun pullGuard(): List<ProbeResult> {
        val f = File(filesDir, GuardService.GUARD_REPORT)
        val sinceStart = System.currentTimeMillis() - (if (guardStartedAt > 0) guardStartedAt else activityBornAt)
        if (!f.exists() || f.lastModified() < activityBornAt) {
            // give the second process a few seconds to come up before treating
            // its silence as sabotage
            val warming = sinceStart < GUARD_GRACE_MS
            Native.setRemote(
                if (warming) 0L else 1L shl 16,
                if (warming) "guard process is starting (${sinceStart}ms)"
                else "guard process produced no report in ${sinceStart}ms - it is not running",
            )
            return listOf(
                ProbeResult(
                    "guard.link", "report from the :guard process",
                    if (warming) Verdict.INFO else Verdict.DETECTED,
                    if (warming) "warming up, ${sinceStart}ms since start (scans every 1.2s)"
                    else "no report after ${sinceStart}ms; :guard is not running",
                    -1,
                )
            )
        }
        val parsed = NativeReport.parse(f.readText())
        val age = System.currentTimeMillis() - f.lastModified()
        val stale = age > 6000
        Native.setRemote(
            if (stale) 1L shl 16 else parsed.gate.toLong(),
            if (stale) "guard report is ${age}ms stale - the guard process was stopped"
            else "guard gate=0x%016x, ${parsed.probes.size} remote probes, ${age}ms old".format(parsed.gate.toLong())
        )
        val head = ProbeResult(
            "guard.link", "report from the :guard process",
            if (stale) Verdict.DETECTED else Verdict.INFO,
            if (stale) "report is ${age}ms old; :guard is not running"
            else "fresh (${age}ms), gate=0x%016x".format(parsed.gate.toLong()),
            -1,
        )
        return listOf(head) + parsed.probes
    }

    override fun runProbes(): List<ProbeResult> {
        val remote = pullGuard()
        val local = NativeReport.parse(Native.scan()).probes
        val status = runCatching { Native.unpackStatus(assets) }.getOrElse { "unpack threw: $it" }
        val unpacked = status.startsWith("decrypted")
        if (unpacked && hiddenLoader == null) loadHidden()
        return local + remote + listOf(
            ProbeResult(
                "dex.unpack", "encrypted payload vs the combined gate",
                if (unpacked) Verdict.CLEAN else Verdict.DETECTED, status, -1,
            ),
            ProbeResult(
                "dex.loaded", "hidden class live in this process",
                if (hiddenLoader != null) Verdict.CLEAN else Verdict.DETECTED, hiddenBanner, -1,
            ),
        )
    }

    private fun loadHidden() {
        val dex = runCatching { Native.unpack(assets) }.getOrNull() ?: run {
            hiddenBanner = "unpack returned null"; return
        }
        try {
            val l = InMemoryDexClassLoader(ByteBuffer.wrap(dex), classLoader)
            hiddenBanner = l.loadClass("id.nikko.rasplab.hidden.Vault")
                .getDeclaredMethod("banner").invoke(null) as String
            hiddenLoader = l
        } catch (t: Throwable) {
            hiddenBanner = "load failed: $t"
        } finally {
            java.util.Arrays.fill(dex, 0)
        }
    }

    override fun revealFlag(results: List<ProbeResult>): String {
        val gate = Native.gate()
        if (hiddenLoader == null) loadHidden()
        val l = hiddenLoader
            ?: return "LOCKED · combined gate=0x%016x · the payload never decrypted".format(gate)
        return try {
            l.loadClass("id.nikko.rasplab.hidden.Vault")
                .getDeclaredMethod("reveal", java.lang.Long.TYPE, String::class.java)
                .invoke(null, gate, "fortress") as String
        } catch (t: Throwable) { "hidden dex threw: $t" }
    }
}
