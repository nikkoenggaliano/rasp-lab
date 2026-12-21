package id.nikko.rasplab.devguard

import android.os.Debug
import android.provider.Settings
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict

internal object Native {
    init { System.loadLibrary("devguard") }
    external fun scan(javaAdb: Int, javaDev: Int, javaAdbWifi: Int, javaDebugger: Int): String
    external fun flag(javaAdb: Int, javaDev: Int, javaAdbWifi: Int, javaDebugger: Int): String
}

/**
 * APP 15 - DevGuard.
 *
 * "Is USB debugging on?" asked three ways, so the answers can be compared.
 *
 * Developer options and USB debugging are not system properties. They are rows
 * in Settings.Global, served by a ContentProvider in system_server and backed
 * by /data/system/users/0/settings_global.xml - which is 0600 system:system,
 * so an app gets EPERM on it. Measured on this device, from inside an app:
 *
 *     Settings.Global.getInt(cr, "adb_enabled")           -> 1
 *     getprop adb_enabled                                  -> "" (not a property)
 *     openat("/data/system/users/0/settings_global.xml")   -> EPERM
 *
 * And the read is cheaper than it looks: the framework caches the values in an
 * android.util.ArrayMap on this process's own heap, so fifty consecutive reads
 * produced zero openat and zero BINDER_WRITE_READ. You are reading a value
 * that already lives in memory the attacker controls.
 *
 * Native code cannot see adb_enabled at all. What it CAN see is the
 * consequence - adbd running, "adb" in the USB function list - and that is
 * what makes the comparison work.
 */
class MainActivity : LabActivity() {

    override val labId = "app15"
    override val labTitle = "DevGuard"
    override val labSubtitle =
        "USB debugging asked three ways: Settings.Global, libc properties, and the property area parsed by hand."
    override val labLayer = "java + libc + raw property area"

    override fun labNotes() = listOf(
        "adb_enabled is NOT a property; its XML is 0600 system:system (EPERM for an app)",
        "50 Settings.Global reads = 0 openat, 0 binder — it is cached in our own heap",
        "L3 maps /dev/__properties__/<context> directly: no libc, nothing to hook",
    )

    private fun g(key: String): Int =
        try { Settings.Global.getInt(contentResolver, key, 0) } catch (t: Throwable) { -1 }

    private fun debuggerFlag(): Int =
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) 1 else 0

    override fun runProbes(): List<ProbeResult> {
        val adb = g(Settings.Global.ADB_ENABLED)
        val dev = g(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        val wifi = g("adb_wifi_enabled")
        val probes = NativeReport.parse(Native.scan(adb, dev, wifi, debuggerFlag())).probes

        // Show the cost of the managed read, measured here rather than claimed.
        val t0 = System.nanoTime()
        repeat(200) { Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) }
        val perRead = (System.nanoTime() - t0) / 200
        return probes + ProbeResult(
            "dev.java.cost", "cost of one Settings.Global read", Verdict.INFO,
            "${perRead}ns per read over 200 reads — a binder round trip is ~50_000ns, " +
                "so this is an in-process cache lookup, not IPC",
            -1,
        )
    }

    override fun revealFlag(results: List<ProbeResult>): String =
        Native.flag(
            g(Settings.Global.ADB_ENABLED),
            g(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED),
            g("adb_wifi_enabled"),
            debuggerFlag(),
        )
}
