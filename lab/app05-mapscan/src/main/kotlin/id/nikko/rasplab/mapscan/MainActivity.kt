package id.nikko.rasplab.mapscan

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("mapscan") }
    external fun scan(): String
    external fun flag(): String
}

/**
 * APP 05 - MapScan.
 *
 * Renaming every string in frida does not help here. The agent is an ELF that
 * has to be mapped executable into the target, and the JS runtime it carries
 * speaks a protocol whose envelope ("frida:rpc") cannot be renamed without
 * breaking the frida client. This is the first app in the lab that a
 * string-patched build does not walk straight past.
 */
class MainActivity : LabActivity() {
    override val labId = "app05"
    override val labTitle = "MapScan"
    override val labSubtitle =
        "Reads /proc/self/maps and the memory behind it. Looks for the SHAPE of an injected agent, not its name."
    override val labLayer = "native · address space"

    override fun labNotes() = listOf(
        "process_vm_readv, so an unreadable page returns EFAULT instead of SIGSEGV",
        "catches memfd + anonymous ELF images that were never dlopen()'d",
        "signature scan targets strings frida cannot rename and still work",
    )

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes
    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
