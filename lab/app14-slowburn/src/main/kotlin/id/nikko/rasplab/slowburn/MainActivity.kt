package id.nikko.rasplab.slowburn

import android.os.Handler
import android.os.Looper
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("slowburn") }
    external fun scan(): String
    external fun flag(): String
    external fun arm(on: Int): Int
    /** 0 = no fuse, 1 = burning, 2 = just applied */
    external fun tick(): Int
}

/**
 * APP 14 - SlowBurn.
 *
 * The detection and the death are deliberately unrelated events. A detector
 * fires, the app keeps working, and somewhere between three and twenty seconds
 * later it dies inside a string formatter, or a UI callback, or a function
 * returning normally.
 *
 * The attacker's usual move - crash, read the backtrace, disable whatever is
 * on it - produces a dead end. Nothing on that stack has anything to do with
 * any check.
 */
class MainActivity : LabActivity() {

    override val labId = "app14"
    override val labTitle = "SlowBurn"
    override val labSubtitle =
        "Detects now, dies later, somewhere else. The crash backtrace names an innocent function."
    override val labLayer = "native · delayed & displaced"

    override fun labNotes() = listOf(
        "fuse: 3-20s random delay, random vector, lit by the detector that fired",
        "vectors never crash where they are applied - they poison and wait",
        "costs you your own crash reporting: every one looks like a memory bug",
    )

    private val ui = Handler(Looper.getMainLooper())
    @Volatile private var armed = false

    private val fuse = object : Runnable {
        override fun run() {
            runCatching { Native.tick() }
            ui.postDelayed(this, 500)
        }
    }
    private val rescan = object : Runnable {
        override fun run() { scan(); ui.postDelayed(this, 2500) }
    }

    override fun onResume() {
        super.onResume()
        ui.postDelayed(fuse, 500)
        ui.postDelayed(rescan, 2500)
    }

    override fun onPause() {
        ui.removeCallbacks(fuse); ui.removeCallbacks(rescan); super.onPause()
    }

    override fun labAction(): Pair<String, String> =
        "⚠" to (if (armed) "DISARM  ·  fuse is live" else "ARM  ·  fuse is cold")

    override fun labActionTint(): Int = if (armed) 0xFFFF4D6D.toInt() else 0xFFFFB224.toInt()

    override fun onLabAction(): String {
        armed = Native.arm(if (armed) 0 else 1) == 1
        return if (armed) "DISARM  ·  fuse is live" else "ARM  ·  fuse is cold"
    }

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes

    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
