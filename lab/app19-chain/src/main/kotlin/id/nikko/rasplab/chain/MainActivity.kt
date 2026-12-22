package id.nikko.rasplab.chain

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("chain") }
    @JvmStatic external fun scan(): String
    @JvmStatic external fun flag(): String
    @JvmStatic external fun arm(on: Int): Int
    @JvmStatic external fun stage(): Int
}

/**
 * APP 19 - Chain.
 *
 * Five kill spellings in series. The driver thread only reaches stage N+1
 * because stage N did not kill it, so every stage is invisible until you close
 * the one in front of it, and the app dying again one second later looks
 * exactly like your fix not working.
 *
 * The flag only comes out if the process is alive after all five have fired,
 * which a clean device cannot do.
 */
class MainActivity : LabActivity() {

    @Volatile private var armed = false

    override val labId = "app19"
    override val labTitle = "Chain"
    override val labSubtitle =
        "Five kill spellings in series, each one only visible once the one before it stops working."
    override val labLayer = "native, reaction"

    override fun labNotes() = listOf(
        "arm it, note which stage took you, close that one, arm again",
        "stages 3 and 5 are raw svc, so there is no libc frame to sit on",
        "the flag needs the process alive after all five have fired",
    )

    override fun labAction(): Pair<String, String> =
        "⚠" to (if (armed) "DISARM  ·  chain is walking" else "ARM  ·  chain is cold")

    override fun labActionTint(): Int =
        if (armed) 0xFFFF4D6D.toInt() else 0xFFFFB224.toInt()

    override fun onLabAction(): String {
        armed = Native.arm(if (armed) 0 else 1) == 1
        return if (armed) "DISARM  ·  chain is walking" else "ARM  ·  chain is cold"
    }

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes

    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
