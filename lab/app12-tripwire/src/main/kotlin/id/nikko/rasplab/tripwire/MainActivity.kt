package id.nikko.rasplab.tripwire

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("tripwire") }
    external fun scan(): String
    external fun flag(): String
    external fun arm(on: Int): Int
}

/**
 * APP 12 - Tripwire.
 *
 * The first app in the lab whose protection is a RESPONSE rather than a
 * report. Seven detectors, seven different ways to die, so that neutralising
 * the reaction takes seven hooks instead of one.
 *
 * Starts disarmed on purpose: an app that kills itself on sight is useless as
 * teaching material. Read the wiring, then press ARM.
 */
class MainActivity : LabActivity() {

    override val labId = "app12"
    override val labTitle = "Tripwire"
    override val labSubtitle =
        "Seven detectors, seven different kill vectors. Blocking one response leaves six."
    override val labLayer = "native · immediate response"

    override fun labNotes() = listOf(
        "each detector owns a different vector: exit_group, tgkill, abort, brk, …",
        "two vectors do not kill when they fire - they poison and let you continue",
        "the report is serialised BEFORE the wires are pulled",
    )

    @Volatile private var armed = false

    override fun labAction(): Pair<String, String> =
        "⚠" to (if (armed) "DISARM  ·  wires are live" else "ARM  ·  wires are idle")

    override fun labActionTint(): Int = if (armed) 0xFFFF4D6D.toInt() else 0xFFFFB224.toInt()

    override fun onLabAction(): String {
        armed = Native.arm(if (armed) 0 else 1) == 1
        return if (armed) "DISARM  ·  wires are live" else "ARM  ·  wires are idle"
    }

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes

    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
