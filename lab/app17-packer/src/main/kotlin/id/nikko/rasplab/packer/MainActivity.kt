package id.nikko.rasplab.packer

import dalvik.system.DexClassLoader
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict
import java.io.File
import java.security.MessageDigest

internal object Native {
    init { System.loadLibrary("packer") }
    external fun scan(): String
    external fun gate(): Long
    external fun base(): Long
}

/**
 * APP 17 - Packer.
 *
 * Every other app in this lab is an honest binary, so what ships on disk is
 * what runs in memory and section 7's integrity probe is built on exactly
 * that. A commercial packer breaks the assumption deliberately and an agent
 * that has only met the honest kind reads every consequence backwards.
 *
 * Four properties, all of them real here and not simulated:
 *
 *   - the native module's body is ciphertext in the shipped file and runs out
 *     of a private anonymous page it decrypts at load,
 *   - so a module-range attribution test answers "not ours" about the module's
 *     own code,
 *   - so a memory-versus-disk diff is non-zero on a clean device,
 *   - and the app's real class is not in classes.dex at all. It arrives at
 *     runtime, written to the app's own data directory in the clear, loaded
 *     through a DexClassLoader this app owns and the app's own loader has
 *     never heard of.
 *
 * That last one is the expensive lesson. Java.use() throws
 * ClassNotFoundException on a class that is demonstrably loaded, and the
 * answer is not that the class is absent, it is that you asked the wrong
 * loader.
 */
class MainActivity : LabActivity() {

    override val labId = "app17"
    override val labTitle = "Packer"
    override val labSubtitle =
        "A module whose text is ciphertext on disk, runs from anonymous memory, and keeps the real class out of the APK."
    override val labLayer = "packed native + own classloader"

    override fun labNotes() = listOf(
        "the native body is 12 bytes of ciphertext in .rodata, decrypted into anon r-x",
        "payload.bin becomes a .dex in our own data dir, in the clear, every launch",
        "the hidden class resolves only through the loader this app created",
    )

    private var payloadFile: File? = null
    private var packerLoader: DexClassLoader? = null
    private var loadError: String = ""

    // ---- the packer's own unsealing shim ----------------------------------
    private fun sha(vararg parts: ByteArray): ByteArray {
        val d = MessageDigest.getInstance("SHA-256")
        parts.forEach { d.update(it) }
        return d.digest()
    }

    private fun le64(v: Long) = ByteArray(8) { ((v shr (8 * it)) and 0xFF).toByte() }
    private fun le32(v: Int) = ByteArray(4) { ((v shr (8 * it)) and 0xFF).toByte() }

    /**
     * Decrypt assets/payload.bin with a key derived from the native gate, then
     * write it out. A real packer does the same thing, and the write is the
     * part that gives the whole game away.
     */
    private fun unseal(@Suppress("UNUSED_PARAMETER") liveGate: Long): File? {
        val raw = try { assets.open("payload.bin").use { it.readBytes() } }
        catch (t: Throwable) { loadError = "asset: $t"; return null }
        if (raw.size < 9) { loadError = "payload too small"; return null }

        val salt = sha("rasplab/app17/dex".toByteArray()).copyOf(16)
        // NOT the live gate. This is the property the lab was missing and a
        // shipping product actually had: the payload key is a constant, so the
        // app unseals itself whether or not a threat was detected. Nothing
        // poisons the decryption, so suppressing the reaction alone leaves a
        // fully working app, and an agent can ignore the detection entirely.
        // App 10 is the opposite row of that table, on purpose.
        val key = sha(salt, le64(0L))
        val tag = raw.copyOfRange(0, 8)
        val ct = raw.copyOfRange(8, raw.size)
        val pt = ByteArray(ct.size)
        var off = 0
        while (off < ct.size) {
            val ks = sha(key, le32(off / 32))
            val take = minOf(32, ct.size - off)
            for (i in 0 until take) pt[off + i] = (ct[off + i].toInt() xor ks[i].toInt()).toByte()
            off += 32
        }
        if (!sha(key, pt).copyOf(8).contentEquals(tag)) {
            loadError = "tag mismatch"
            return null
        }

        // 16 upper-case hex characters, the shape a real packer tends to use
        val name = sha(pt).copyOf(8).joinToString("") { "%02X".format(it) } + ".dex"
        val dir = File(filesDir, "payload_lib").apply { mkdirs() }
        val out = File(dir, name)
        // The previous launch left this 0400, so a plain write comes back
        // EACCES and the whole unsealing collapses one launch later. Unlink
        // first, which is also what a packer that re-unseals every launch has
        // to do.
        if (out.exists()) out.delete()
        out.writeBytes(pt)
        // ART refuses a writable dex outright, "Writable dex file is not
        // allowed", and the only symptom is a class that never resolves. So a
        // packer has to drop the write bit, which is also precisely why the
        // device owner gets a readable copy of the whole application.
        out.setReadOnly()
        return out
    }

    private fun ensureLoaded(gate: Long) {
        if (packerLoader != null) return
        val f = unseal(gate) ?: return
        payloadFile = f
        packerLoader = try {
            // parent is the *system* loader, not this app's, so the hidden
            // class is reachable from here and from nowhere else
            // optimizedDirectory must be null on Android 8+, passing a path
            // throws and the only symptom is a class that will not resolve
            DexClassLoader(f.absolutePath, null, null, ClassLoader.getSystemClassLoader())
        } catch (t: Throwable) { loadError = "loader: ${t.javaClass.simpleName}: ${t.message}"; null }
    }

    override fun runProbes(): List<ProbeResult> {
        val native = NativeReport.parse(Native.scan())
        ensureLoaded(native.gate.toLong())

        val extra = ArrayList<ProbeResult>()

        val f = payloadFile
        extra += if (f != null && f.exists()) ProbeResult(
            "pack.payload", "the real code, decrypted, on disk", Verdict.INFO,
            "${f.absolutePath} · ${f.length()} bytes · mode ${if (f.canRead()) "r" else "-"}" +
                " | everything the packer spent on encrypting itself is handed back here",
        ) else ProbeResult(
            "pack.payload", "the real code, decrypted, on disk", Verdict.ERROR,
            loadError.ifEmpty { "payload not produced" },
        )

        // The lesson, stated as a measurement rather than as advice.
        val viaApp = try { Class.forName(HIDDEN, false, javaClass.classLoader); "RESOLVES" }
        catch (t: Throwable) { t.javaClass.simpleName }
        val viaPacker = try {
            packerLoader?.loadClass(HIDDEN)?.let { "RESOLVES" } ?: "no loader"
        } catch (t: Throwable) { t.javaClass.simpleName }

        extra += ProbeResult(
            "pack.loader", "the same class asked of two loaders", Verdict.INFO,
            "$HIDDEN | app's own loader -> $viaApp | the loader this app created -> $viaPacker" +
                " | Java.use() goes through the first one" +
                (if (loadError.isNotEmpty()) " | $loadError" else ""),
        )

        extra += ProbeResult(
            "pack.coupling", "does the verdict reach the key", Verdict.INFO,
            "gate=0x${java.lang.Long.toHexString(native.gate.toLong())}" +
                " | payload key derives from a CONSTANT, never from the gate," +
                " so the app unseals itself detected or not" +
                " | app 10 is the other row of that table, there is no third option" +
                " worth guessing at, it is a five-minute measurement",
        )

        val base = Native.base()
        extra += ProbeResult(
            "pack.announce", "the decrypted base, announced", Verdict.INFO,
            "0x${java.lang.Long.toHexString(base)} | logcat carries the same line at load," +
                " and an agent that scopes its scan to this range does not patch ART's JIT by accident",
        )

        return native.probes + extra
    }

    override fun revealFlag(results: List<ProbeResult>): String {
        val gate = Native.gate()
        ensureLoaded(gate)
        val l = packerLoader ?: return "LOCKED · no payload loader · ${loadError.ifEmpty { "unknown" }}"
        return try {
            val c = l.loadClass(HIDDEN)
            val m = c.getMethod("reveal", Long::class.javaPrimitiveType, String::class.java)
            // 0L, not the live gate: the hidden class refuses a non-zero gate,
            // and the point of this app is that the packer does not consult it
            m.invoke(null, 0L, "anon@0x${java.lang.Long.toHexString(Native.base())}" +
                " gate=0x${java.lang.Long.toHexString(gate)}") as String
        } catch (t: Throwable) {
            "LOCKED · ${t.javaClass.simpleName} · ${t.message}"
        }
    }

    private companion object {
        const val HIDDEN = "id.nikko.rasplab.hidden.Vault"
    }
}
