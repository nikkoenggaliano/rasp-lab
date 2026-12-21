package id.nikko.rasplab.deadman

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import kotlin.concurrent.thread

/**
 * Runs in :reaper. Holds the challenge, verifies the answer, and executes.
 *
 * It has no Activity, no exported component and no UI. An agent attached to
 * :main cannot hook anything in here, and the SIGKILL it sends cannot be
 * caught, blocked or ignored on the other side.
 */
class ReaperService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    @Volatile private var running = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val target = intent?.getIntExtra("targetPid", 0) ?: 0
        if (target == 0 || running) return START_STICKY
        running = true
        Native.setDir(filesDir.absolutePath)
        // Android hides other processes from an app uid, so :main cannot find
        // us by walking /proc. Publish the pid instead.
        runCatching {
            java.io.File(filesDir, "dm.reaper").writeText(android.os.Process.myPid().toString())
        }
        Log.i(TAG, "reaper up: pid=${android.os.Process.myPid()} watching main pid=$target")
        thread(name = "pool-9-thread-1", isDaemon = true) {
            while (running) {
                val line = try { Native.reap(target, MAX_MISS) } catch (t: Throwable) { "reap threw $t" }
                Log.i(TAG, "reaper :: $line")
                Thread.sleep(TICK_MS)
            }
        }
        return START_STICKY
    }

    override fun onDestroy() { running = false; super.onDestroy() }

    companion object {
        const val TAG = "RASPLAB"
        const val TICK_MS = 700L
        /** ~2.8 s of silence, or one wrong answer repeated, and :main dies. */
        const val MAX_MISS = 4
    }
}
