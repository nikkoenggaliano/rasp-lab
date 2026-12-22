package id.nikko.rasplab.earlyjni

import android.app.Application
import android.content.Context
import android.util.Log

/**
 * The library loads here, in attachBaseContext, which is the earliest point an
 * app controls. That is not a detail, it is the entire design.
 *
 * attachBaseContext runs inside ActivityThread.handleBindApplication, before
 * Application.onCreate, before any ContentProvider, and a very long time
 * before the first Activity. JNI_OnLoad runs on this thread, takes its verdict
 * and writes it down, and by the time an injected agent's Java bridge is
 * usable there is nothing left to influence.
 *
 * A product that puts its deciding check here is buying real time, and paying
 * for it in hand-written JNI with an exception check after every call. Section
 * 14 is about both halves of that trade.
 */
class LabApp : Application() {
    override fun attachBaseContext(base: Context?) {
        super.attachBaseContext(base)
        val t0 = System.nanoTime()
        Native.since()                      // touching the object loads the library
        Log.i("RASPLAB", "app18 library loaded inside attachBaseContext, " +
            "${(System.nanoTime() - t0) / 1_000_000} ms of app time spent here")
    }
}
