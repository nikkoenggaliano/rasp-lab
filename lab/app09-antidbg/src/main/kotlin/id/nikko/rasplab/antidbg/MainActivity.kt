package id.nikko.rasplab.antidbg

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("antidbg") }
    external fun scan(): String
    external fun flag(): String
}

/**
 * APP 09 - AntiDbg.
 *
 * Not a detector: a denial. Linux allows exactly one tracer per thread, so the
 * app forks a child that PTRACE_SEIZEs it on the first scan. From then on
 * frida's injector gets EPERM instead of a foothold, and the app only has to
 * notice if TracerPid stops being its own child.
 *
 * PTRACE_SEIZE rather than PTRACE_ATTACH on purpose: SEIZE does not stop the
 * tracee, so the app keeps running normally while the slot stays occupied.
 */
class MainActivity : LabActivity() {
    override val labId = "app09"
    override val labTitle = "AntiDbg"
    override val labSubtitle =
        "Occupies its own ptrace slot with a forked guard, then watches for the slot changing hands."
    override val labLayer = "native · ptrace & timing"

    override fun labNotes() = listOf(
        "guard is forked with raw clone(), speaks only raw syscalls, never touches ART",
        "PR_SET_PDEATHSIG so the guard dies with the app",
        "timing baseline is taken in .init_array and compared per scan",
    )

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes
    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
