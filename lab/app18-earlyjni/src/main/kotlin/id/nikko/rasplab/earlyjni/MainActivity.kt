package id.nikko.rasplab.earlyjni

import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict

/**
 * Bound with RegisterNatives from JNI_OnLoad, so none of these three has a
 * Java_* symbol in the shipped library.
 */
internal object Native {
    init { System.loadLibrary("earlyjni") }
    @JvmStatic external fun scan(): String
    @JvmStatic external fun flag(): String
    @JvmStatic external fun since(): Long
}

/**
 * APP 18 - EarlyJNI.
 *
 * The deciding check in this app runs inside JNI_OnLoad, which runs when
 * System.loadLibrary runs, which is before this Activity exists. By the time
 * frida's Java bridge is usable the verdict has been taken, written down and
 * never looked at again.
 *
 * So a Java.use() hook aimed at the check is not slow, it is too late, and
 * those are different problems with different answers. The answer is ART's own
 * JNI entry points, which need no bridge and are hookable from the first
 * instruction, which is section 14.
 */
class MainActivity : LabActivity() {

    override val labId = "app18"
    override val labTitle = "EarlyJNI"
    override val labSubtitle =
        "The verdict is taken inside JNI_OnLoad, through the JNIEnv table, before the Java bridge exists."
    override val labLayer = "native, before the bridge"

    override fun labNotes() = listOf(
        "every method here is bound with RegisterNatives, so there is no Java_* export",
        "the check calls the VARIADIC CallStaticObjectMethod, never the ...V form",
        "ask Native.since() from your agent to time your own arrival against the check",
    )

    override fun runProbes(): List<ProbeResult> {
        val probes = NativeReport.parse(Native.scan()).probes
        // The number an agent actually needs, measured here rather than claimed.
        return probes + ProbeResult(
            "early.now", "how late this screen is", Verdict.INFO,
            "${Native.since()} ms since the library loaded, and the Activity is only being" +
                " drawn now | anything an agent does through Java happens after this point",
        )
    }

    override fun revealFlag(results: List<ProbeResult>): String = Native.flag()
}
