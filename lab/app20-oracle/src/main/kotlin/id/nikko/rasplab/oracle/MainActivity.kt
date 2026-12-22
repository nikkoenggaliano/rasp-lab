package id.nikko.rasplab.oracle

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("oracle") }
    @JvmStatic external fun scan(): String
    @JvmStatic external fun flag(): String
}

/**
 * APP 20 - Oracle.
 *
 * This app writes down why it blocked you, in a labelled file, in its own data
 * directory, every launch. Not because anybody was careless, but because a
 * vendor who cannot tell a customer WHY an install was refused cannot support
 * the product.
 *
 * So before you reverse anything, look at what the thing has already written
 * about itself. Every launch here costs you one `run-as cat` and teaches you
 * one named check, and the order of the checks falls out for free.
 */
class MainActivity : LabActivity() {

    override val labId = "app20"
    override val labTitle = "Oracle"
    override val labSubtitle =
        "It writes down which check failed, and when, in a file you can just read."
    override val labLayer = "telemetry"

    override fun labNotes() = listOf(
        "adb shell run-as id.nikko.rasplab.oracle ls files/.reports",
        "first failing check only, so one launch teaches one name",
        "the ms field is from this app's own init, not from process start",
    )

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes

    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
