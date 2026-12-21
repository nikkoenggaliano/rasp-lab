package id.nikko.rasplab.threadscan

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("threadscan") }
    external fun scan(): String
    external fun flag(): String
}

/**
 * APP 06 - ThreadScan.
 *
 * This app is the argument against blacklists. Probe 1 looks for the names
 * everyone knows ("gum-js-loop", "gmain") and the names firda renames them to.
 * Probe 3 throws the blacklist away and demands that EVERY thread in the
 * process carry a name from the Android vocabulary - which is the version that
 * survives an attacker with a sed script.
 */
class MainActivity : LabActivity() {
    override val labId = "app06"
    override val labTitle = "ThreadScan"
    override val labSubtitle =
        "Enumerates /proc/self/task with getdents64. Blacklist, then baseline diff, then allowlist."
    override val labLayer = "native · tasks"

    override fun labNotes() = listOf(
        "blacklist covers upstream frida AND the firda 17.30.0 rename map",
        "baseline is captured in .init_array, before an attach can land",
        "allowlist probe needs the attacker to collide with a name already in use",
    )

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes
    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
