package id.nikko.rasplab.fortress

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import java.io.File
import kotlin.concurrent.thread

/**
 * Runs in :guard - a different process, a different address space.
 *
 * `frida -U attach id.nikko.rasplab.fortress` injects into :main. Nothing it
 * does there reaches this code. The guard reads /proc/<main>/maps and
 * /proc/<main>/task from the outside and drops its verdict in a file the main
 * process folds into its key.
 *
 * To silence the fortress you now have to be in both processes at once, and
 * :guard has no Activity, no exported component and no launcher icon - you
 * have to go and find it.
 */
class GuardService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    @Volatile private var running = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val target = intent?.getIntExtra("targetPid", 0) ?: 0
        val expectTracer = intent?.getIntExtra("expectTracer", 0) ?: 0
        if (target == 0 || running) return START_STICKY
        running = true
        thread(name = "pool-9-thread-1", isDaemon = true) {
            val out = File(filesDir, GUARD_REPORT)
            while (running) {
                val report = try {
                    Native.guardScan(target, expectTracer)
                } catch (t: Throwable) {
                    ""
                }
                runCatching { out.writeText(report) }
                Log.i("RASPLAB", "guard[pid=${android.os.Process.myPid()}] scanned target=$target")
                Thread.sleep(1200)
            }
        }
        return START_STICKY
    }

    override fun onDestroy() { running = false; super.onDestroy() }

    companion object {
        const val GUARD_REPORT = "guard-report.txt"
    }
}
