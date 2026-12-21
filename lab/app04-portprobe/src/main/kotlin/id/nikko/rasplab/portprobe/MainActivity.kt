package id.nikko.rasplab.portprobe

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("portprobe") }
    external fun scan(): String
    external fun flag(): String
}

/**
 * APP 04 - PortProbe.
 *
 * The narrowest module in the lab on purpose: it only looks at sockets.
 * It exists so the write-up can walk the five generations of "find the frida
 * port" and show exactly which one survives `frida-server -l 127.0.0.1:1337`.
 */
class MainActivity : LabActivity() {

    override val labId = "app04"
    override val labTitle = "PortProbe"
    override val labSubtitle =
        "Finds the frida control channel on the network layer. Five generations of the same idea, raw svc only."
    override val labLayer = "native · sockets"

    override fun labNotes() = listOf(
        "socket()/connect() go through svc #0, not libc",
        "sweep probe handshakes EVERY listening port, not just 27042",
        "flag key is derived from the native evidence bitmap",
    )

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes

    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
