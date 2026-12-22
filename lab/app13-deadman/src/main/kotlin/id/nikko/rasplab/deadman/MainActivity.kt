package id.nikko.rasplab.deadman

import android.content.Intent
import android.os.Handler
import android.os.Looper
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict
import kotlin.concurrent.thread

/**
 * APP 13 - Deadman.
 *
 * App 12's responses all run inside the process being attacked, so all of them
 * are reachable eventually. This one does not respond at all: it proves it is
 * clean, every 700ms, to an executioner in another process.
 *
 * The proof is SHA256(secret ‖ nonce ‖ LE64(gate)) and :reaper only accepts
 * the value for gate == 0. Get detected, freeze the process, suspend the
 * beating thread, or hook the beat to lie - any of those stops a VALID answer
 * arriving, and about two seconds later :reaper sends SIGKILL.
 *
 * There is nothing in this process to hook that changes that.
 */
class MainActivity : LabActivity() {

    override val labId = "app13"
    override val labTitle = "Deadman"
    override val labSubtitle =
        "Proves it is clean to another process every 700ms. Stop proving it and :reaper sends SIGKILL."
    override val labLayer = "native · out-of-process response"

    override fun labNotes() = listOf(
        "answer = SHA256(secret | nonce | LE64(gate)); only gate=0 verifies",
        "SIGKILL from another pid: no handler, no libc hook, nothing to patch",
        "mutual - :main exits if :reaper disappears, so killing it first is no help",
    )

    private val ui = Handler(Looper.getMainLooper())
    @Volatile private var reaperPid = 0
    @Volatile private var beating = true
    @Volatile private var lastGate = -1L
    @Volatile private var beats = 0

    private val tick = object : Runnable {
        override fun run() { scan(); ui.postDelayed(this, 2500) }
    }

    override fun onResume() {
        super.onResume()
        Native.setDir(filesDir.absolutePath)
        // A pid file left over from a previous launch names a process that no
        // longer exists, so the mutual deadman probes a dead pid, decides the
        // executioner is gone and exits this process about a second after
        // start-up. Clear it and wait for the new reaper to publish.
        runCatching { java.io.File(filesDir, "dm.reaper").delete() }
        runCatching { java.io.File(filesDir, "dm.beat").delete() }
        startService(Intent(this, ReaperService::class.java)
            .putExtra("targetPid", android.os.Process.myPid()))
        resolveReaperPid()
        startBeating()
        ui.postDelayed(tick, 2500)
    }

    override fun onPause() { ui.removeCallbacks(tick); super.onPause() }

    private fun resolveReaperPid() = thread(isDaemon = true) {
        // hidepid means we cannot enumerate /proc to find it; the reaper
        // publishes its pid into the app's own files dir instead
        repeat(40) {
            val p = runCatching {
                java.io.File(filesDir, "dm.reaper").readText().trim().toIntOrNull()
            }.getOrNull()
            if (p != null && p > 0) { reaperPid = p; return@thread }
            Thread.sleep(250)
        }
    }

    /**
     * The heartbeat. Note it runs on its own thread, not the UI thread: if an
     * attacker suspends the main thread to inspect the app, the beat keeps
     * going - but if they suspend the WHOLE process, it stops and :reaper acts.
     */
    private fun startBeating() = thread(name = "pool-5-thread-1", isDaemon = true) {
        while (true) {
            if (beating) {
                lastGate = runCatching { Native.beat() }.getOrDefault(-3L)
                beats++
            }
            if (reaperPid > 0) runCatching { Native.watchReaper(reaperPid) }
            Thread.sleep(300)   // comfortably faster than :reaper's 700ms tick
        }
    }

    override fun labAction(): Pair<String, String> =
        "⚠" to (if (beating) "STOP the heartbeat  ·  ~2s to live" else "RESUME the heartbeat")

    override fun labActionTint(): Int = if (beating) 0xFFFFB224.toInt() else 0xFF2EE6A8.toInt()

    override fun onLabAction(): String {
        beating = !beating
        return if (beating) "STOP the heartbeat  ·  ~2s to live" else "RESUME the heartbeat"
    }

    override fun runProbes(): List<ProbeResult> {
        val probes = NativeReport.parse(Native.scan(reaperPid, 0)).probes
        return probes + ProbeResult(
            "dm.beat", "heartbeat thread",
            if (beating) Verdict.CLEAN else Verdict.DETECTED,
            if (beating) "beating · $beats answers sent · last proved gate=0x%016x".format(lastGate)
            else "STOPPED after $beats answers — :reaper (pid $reaperPid) will SIGKILL this process in ~2s",
            -1,
        )
    }

    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
