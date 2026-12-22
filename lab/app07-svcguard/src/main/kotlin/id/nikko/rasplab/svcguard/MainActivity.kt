package id.nikko.rasplab.svcguard

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult

internal object Native {
    init { System.loadLibrary("svcguard") }
    external fun scan(): String
    external fun flag(): String
}

/**
 * APP 07 - SvcGuard. The hard one.
 *
 * Every other app in this lab asks libc a question and believes the answer.
 * This one asks the kernel with `svc #0` and then asks libc the same question.
 * Disagreement IS the detection, so there is nothing to fingerprint and
 * nothing to keep up to date.
 *
 * To get past it you must make libc and the kernel tell the same story, which
 * means not hooking libc at all - or going under the syscall (KernelSU module,
 * seccomp-notify), or rewriting our instruction stream with Stalker, or
 * patching our .text, which app08 is watching for.
 */
class MainActivity : LabActivity() {
    override val labId = "app07"
    override val labTitle = "SvcGuard"
    override val labSubtitle =
        "Raw AArch64 svc #0 against libc. Detects the ACT of hooking rather than any particular hooker."
    override val labLayer = "native · syscall"

    override fun labNotes() = listOf(
        "no libc on the detection path: mov x8,#nr ; svc #0 inside our own .text",
        "symbols resolved by walking .dynamic by hand, dlsym is never called",
        "libc prologues are diffed against the bytes in /apex/.../libc.so",
    )

    override fun runProbes(): List<ProbeResult> = NativeReport.parse(Native.scan()).probes
    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
