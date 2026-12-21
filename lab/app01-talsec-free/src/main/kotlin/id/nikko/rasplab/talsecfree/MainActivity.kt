package id.nikko.rasplab.talsecfree

import android.content.pm.PackageManager
import com.aheaditec.talsec_security.security.api.SuspiciousAppInfo
import com.aheaditec.talsec_security.security.api.ThreatListener
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap

/**
 * APP 01 - freeRASP Community 16.0.1, integrated the way the vendor documents it.
 *
 * freeRASP is a PUSH API: it runs its own checks on its own schedule inside
 * libsecurity.so and tells you about them through a LocalBroadcast to a
 * ThreatListener. There is no "is the device rooted?" call to make.
 *
 * That shape is the whole lesson of this app. Between the native detector and
 * your code sits a BroadcastReceiver and an interface implementation, both of
 * them ordinary Java objects. The detection can be perfect and still never
 * reach the screen.
 */
class MainActivity : LabActivity(), ThreatListener.ThreatDetected, ThreatListener.DeviceState {

    override val labId = "app01"
    override val labTitle = "freeRASP"
    override val labSubtitle =
        "Talsec freeRASP Community 16.0.1, stock integration. Native detectors, managed delivery."
    override val labLayer = "vendor SDK · push callbacks"

    override fun labNotes() = listOf(
        "SDK ships libsecurity/libclib/libtmlib/libpolarssl + libpbkdf2_native",
        "verdicts arrive on a LocalBroadcast -> ThreatListener, not by polling",
        "dev mode (prod=false): no telemetry leaves the device",
    )

    private val fired = Collections.newSetFromMap(ConcurrentHashMap<String, Boolean>())
    private val detail = ConcurrentHashMap<String, String>()
    private val listener = ThreatListener(this, this)

    override fun onResume() {
        super.onResume()
        listener.registerListener(this)
        scan()
    }

    override fun onPause() {
        listener.unregisterListener(this)
        super.onPause()
    }

    private fun mark(id: String, info: String = "") {
        fired.add(id)
        if (info.isNotEmpty()) detail[id] = info
        runOnUiThread { scan() }
    }

    // ---- ThreatListener.ThreatDetected ------------------------------------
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
    override fun onMalwareDetected(packages: MutableList<SuspiciousAppInfo>?) =
        mark("malware", packages.orEmpty().joinToString(", ") {
            it.packageInfo.packageName + " (" + it.reason + ")"
        }.ifEmpty { "list empty" })

    // ---- ThreatListener.DeviceState ---------------------------------------
    override fun onUnlockedDeviceDetected() = mark("noPasscode")
    override fun onHardwareBackedKeystoreNotAvailableDetected() = mark("noHwKeystore")
    override fun onDeveloperModeDetected() = mark("devMode")
    override fun onADBEnabledDetected() = mark("adbEnabled")
    override fun onSystemVPNDetected() = mark("systemVpn")

    // ----------------------------------------------------------------------
    private data class Check(val id: String, val name: String, val bit: Int, val note: String)

    private val checks = listOf(
        Check("root", "onRootDetected", 0, "su / magisk / ksu / dangerous props"),
        Check("hook", "onHookDetected", 1, "frida, Xposed, substrate - the one this lab cares about"),
        Check("debugger", "onDebuggerDetected", 2, "JDWP + native tracer"),
        Check("emulator", "onEmulatorDetected", 3, "QEMU / goldfish / build fingerprints"),
        Check("tamper", "onTamperDetected", 4, "package name + signing cert hash mismatch"),
        Check("installSource", "onUntrustedInstallationSourceDetected", 5, "installer not Play or an allowed store"),
        Check("deviceBinding", "onDeviceBindingDetected", 6, "app data moved to another device"),
        Check("obfuscation", "onObfuscationIssuesDetected", 7, "release build shipped unobfuscated"),
        Check("malware", "onMalwareDetected", 8, "blocklisted packages / suspicious permissions"),
        Check("screenshot", "onScreenshotDetected", 9, "needs Talsec.blockScreenCapture"),
        Check("screenRecording", "onScreenRecordingDetected", 10, "media projection active"),
        Check("multiInstance", "onMultiInstanceDetected", 11, "cloned app container"),
        Check("noPasscode", "onUnlockedDeviceDetected", 12, "device has no screen lock"),
        Check("noHwKeystore", "onHardwareBackedKeystoreNotAvailableDetected", 13, "no StrongBox / TEE keystore"),
        Check("devMode", "onDeveloperModeDetected", 14, "developer options enabled"),
        Check("adbEnabled", "onADBEnabledDetected", 15, "USB debugging enabled"),
        Check("systemVpn", "onSystemVPNDetected", 16, "a VPN profile is active"),
    )

    override fun runProbes(): List<ProbeResult> {
        val out = ArrayList<ProbeResult>(checks.size + 1)
        out.add(
            ProbeResult(
                "talsec.sdk", "freeRASP runtime", Verdict.INFO,
                "Talsec.start called=" + TalsecApp.started +
                    " | pkg=" + packageName +
                    " | expected=" + TalsecApp.EXPECTED_PACKAGE_NAME +
                    " | callbacks seen=" + fired.size + "/" + checks.size +
                    " | installer=" + installerName(),
                -1,
            )
        )
        checks.forEach { c ->
            val hit = fired.contains(c.id)
            out.add(
                ProbeResult(
                    "talsec." + c.id, c.name,
                    if (hit) Verdict.DETECTED else Verdict.CLEAN,
                    (if (hit) "FIRED" else "not fired") + " · " + c.note +
                        (detail[c.id]?.let { " · $it" } ?: ""),
                    c.bit,
                )
            )
        }
        return out
    }

    private fun installerName(): String = try {
        if (android.os.Build.VERSION.SDK_INT >= 30)
            packageManager.getInstallSourceInfo(packageName).installingPackageName ?: "null (adb install)"
        else @Suppress("DEPRECATION") (packageManager.getInstallerPackageName(packageName) ?: "null (adb install)")
    } catch (e: PackageManager.NameNotFoundException) { "unknown" }
}
