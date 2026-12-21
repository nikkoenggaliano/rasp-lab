package id.nikko.rasplab.fortress

import android.content.res.AssetManager

/**
 * Bound with RegisterNatives from JNI_OnLoad - libfortress.so exports
 * JNI_OnLoad and nothing else, so there is no `Java_..._scan` for
 * Module.findExportByName() to return.
 */
internal object Native {
    init { System.loadLibrary("fortress") }
    external fun scan(): String
    external fun guardScan(targetPid: Int, expectTracer: Int): String
    external fun setRemote(gate: Long, note: String)
    external fun guardPid(): Int
    external fun gate(): Long
    external fun allowGuard()
    external fun unpack(assets: AssetManager): ByteArray?
    external fun unpackStatus(assets: AssetManager): String
    external fun flag(): String
}
