package id.nikko.rasplab.deadman

internal object Native {
    init { System.loadLibrary("deadman") }
    external fun setDir(dir: String)
    external fun scan(reaperPid: Int, misses: Int): String
    external fun flag(): String
    /** :main — answer the reaper's challenge. Returns the gate it just proved. */
    external fun beat(): Long
    /** :main — exit if the executioner is gone. */
    external fun watchReaper(reaperPid: Int): Int
    /** :reaper — verify the last answer, kill if out of patience, post a new nonce. */
    external fun reap(targetPid: Int, maxMiss: Int): String
}
