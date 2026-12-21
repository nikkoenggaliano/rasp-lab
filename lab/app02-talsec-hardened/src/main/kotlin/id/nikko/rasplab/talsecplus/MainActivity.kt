package id.nikko.rasplab.talsecplus

import com.aheaditec.talsec_security.security.api.SuspiciousAppInfo
import com.aheaditec.talsec_security.security.api.ThreatListener
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap

internal object Native {
    init { System.loadLibrary("raspguard") }
    external fun scan(sdkThreats: Int, listenerRegistered: Boolean): String
    external fun flag(sdkThreats: Int, listenerRegistered: Boolean): String
}

/**
 * APP 02 - freeRASP + Guard.
 *
 * Same SDK as app 01, same integration, same callbacks. What is added is a
 * native guard that (a) checks freeRASP itself is loaded and unpatched,
 * (b) forms its own opinion, and (c) owns the flag.
 *
 * The interesting failure mode is the third probe row. Silencing the Java
 * listener - the one-line bypass that beats app 01 outright - makes the SDK
 * report a clean device while the guard is staring at an injected agent.
 * Those two statements cannot both be true, and the disagreement is a
 * stronger signal than either detector produces on its own.
 */
class MainActivity : LabActivity(), ThreatListener.ThreatDetected, ThreatListener.DeviceState {

    override val labId = "app02"
    override val labTitle = "freeRASP + Guard"
    override val labSubtitle =
        "The free SDK, plus the three things a paid RASP adds: it watches itself, it cross-checks, and the flag is native."
    override val labLayer = "vendor SDK + native guard"

    override fun labNotes() = listOf(
        "libsecurity.so is prologue-diffed against the copy inside the APK",
        "the guard runs its own maps/thread/port detectors",
        "SDK says clean + guard says dirty = the delivery path was cut",
    )

    private val fired = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
    private val listener = ThreatListener(this, this)
    @Volatile private var registered = false

    /**
     * LabActivity runs its first scan from onCreate, which is before onResume
     * has had a chance to register the listener. Without this the very first
     * report accuses the app of unregistering its own ThreatListener.
     */
    @Volatile private var hasResumed = false

    override fun onResume() {
        super.onResume()
        listener.registerListener(this); registered = true; hasResumed = true
        scan()
    }

    override fun onPause() {
        listener.unregisterListener(this); registered = false
        super.onPause()
    }

    private fun mark(id: String) { fired.add(id); runOnUiThread { scan() } }

    override fun onRootDetected() = mark("root")
    override fun onDebuggerDetected() = mark("debugger")
    override fun onEmulatorDetected() = mark("emulator")
    override fun onTamperDetected() = mark("tamper")
    override fun onUntrustedInstallationSourceDetected() = mark("installSource")
    override fun onHookDetected() = mark("hook")
    override fun onDeviceBindingDetected() = mark("deviceBinding")
    override fun onObfuscationIssuesDetected() = mark("obfuscation")
    override fun onScreenshotDetected() = mark("screenshot")
    override fun onScreenRecordingDetected() = mark("screenRecording")
    override fun onMultiInstanceDetected() = mark("multiInstance")
    override fun onMalwareDetected(packages: MutableList<SuspiciousAppInfo>?) = mark("malware")
    override fun onUnlockedDeviceDetected() = mark("noPasscode")
    override fun onHardwareBackedKeystoreNotAvailableDetected() = mark("noHwKeystore")
    override fun onDeveloperModeDetected() = mark("devMode")
    override fun onADBEnabledDetected() = mark("adbEnabled")
    override fun onSystemVPNDetected() = mark("systemVpn")

    /** Only the threats that mean "someone is inside the process". */
    private fun instrumentationThreats(): Int =
        listOf("hook", "debugger", "root", "tamper").count { fired.contains(it) }

    override fun runProbes(): List<ProbeResult> {
        val sdkHits = instrumentationThreats()
        val out = ArrayList<ProbeResult>(12)
        out.add(
            ProbeResult(
                "talsec.sdk", "freeRASP verdict (push API)",
                if (sdkHits > 0) Verdict.DETECTED else Verdict.CLEAN,
                "instrumentation callbacks fired=" + sdkHits +
                    " of {hook, debugger, root, tamper} | all callbacks seen=" + fired.size +
                    (if (fired.isEmpty()) " | SDK needs ~3s after start before its first verdict" else " | " + fired.sorted().joinToString(",")),
                -1,
            )
        )
        out.addAll(NativeReport.parse(Native.scan(sdkHits, if (hasResumed) registered else true)).probes)
        return out
    }

    override fun revealFlag(results: List<ProbeResult>): String =
        Native.flag(instrumentationThreats(), registered)
}
