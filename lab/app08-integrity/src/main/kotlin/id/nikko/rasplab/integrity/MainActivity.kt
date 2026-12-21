package id.nikko.rasplab.integrity

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("integrity") }
    external fun scan(): String
    external fun flag(): String
}

/**
 * APP 08 - Integrity.
 *
 * Walks the dynamic symbol table of a module, and for every exported function
 * compares the first 16 bytes in memory with the same 16 bytes read out of the
 * ELF on disk with raw svc. Any AArch64 inline-hook backend - Interceptor,
 * Dobby, ShadowHook, xHook - has to write into that window.
 *
 * It has no signature database, so it fires on tools that did not exist when
 * it was written. The cost is that Interceptor.replace on a function nobody
 * exports is invisible to it.
 */
class MainActivity : LabActivity() {
    override val labId = "app08"
    override val labTitle = "Integrity"
    override val labSubtitle =
        "Diffs every exported prologue in libintegrity, libc and libart against the on-disk ELF."
    override val labLayer = "native · code integrity"

    override fun labNotes() = listOf(
        "~10k prologues compared per scan, all file reads through svc",
        "classifies the patch: LDR/BR, B imm26, ADRP+ADD+BR, BRK",
        "GOT slots must resolve into file-backed code, never anonymous memory",
    )

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes
    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
