package id.nikko.rasplab.dexcrypt

import android.content.res.AssetManager
import dalvik.system.InMemoryDexClassLoader
import id.nikko.rasplab.ui.LabActivity
import id.nikko.rasplab.ui.NativeReport
import id.nikko.rasplab.ui.ProbeResult
import id.nikko.rasplab.ui.Verdict
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Note there is no `System.loadLibrary` visible symbol table to grep: the
 * native methods below are bound by RegisterNatives from JNI_OnLoad, so
 * `Java_id_nikko_rasplab_dexcrypt_Native_scan` does not exist in
 * libunpack.so and Module.findExportByName() for it returns null.
 */
internal object Native {
    init { System.loadLibrary("unpack") }
    external fun scan(): String
    external fun flag(): String
    external fun gate(): Long
    external fun unpack(assets: AssetManager): ByteArray?
    external fun unpackStatus(assets: AssetManager): String
}

/**
 * APP 10 - DexCrypt.
 *
 * The lab's answer to "what does the expensive product actually do that the
 * free one doesn't". Not more checks - a different relationship between the
 * checks and the secret.
 *
 * In apps 03-09 the detectors produce a boolean and something downstream
 * believes it. Here the detectors produce KEY MATERIAL. The real logic lives
 * in a DEX that is ciphertext in the APK and only becomes bytecode if the
 * evidence bitmap comes out zero. "Just return false" produces a wrong key,
 * a failed tag, and no bytes at all.
 */
class MainActivity : LabActivity() {

    override val labId = "app10"
    override val labTitle = "DexCrypt"
    override val labSubtitle =
        "The business logic is an encrypted DEX whose key is the detection state. There is no boolean to flip."
    override val labLayer = "native packer · in-memory DEX"

    override fun labNotes() = listOf(
        "assets/payload.bin = tag8 || SHA256-CTR(dex), key = SHA256(salt || gate)",
        "ciphertext is read via AAssetManager inside native, never as a Java byte[]",
        "JNI bound by RegisterNatives: no Java_* symbols to find in the .so",
    )

    @Volatile private var hiddenLoader: InMemoryDexClassLoader? = null
    @Volatile private var hiddenBanner: String = "not loaded"

    override fun runProbes(): List<ProbeResult> {
        val out = ArrayList<ProbeResult>(10)
        out.addAll(NativeReport.parse(Native.scan()).probes)

        val raw = runCatching { assets.open("payload.bin").use { it.readBytes() } }.getOrNull()
        out.add(
            ProbeResult(
                "dex.payload", "encrypted payload in assets",
                if (raw == null) Verdict.ERROR else Verdict.INFO,
                if (raw == null) "assets/payload.bin unreadable"
                else "payload.bin ${raw.size}B · sha256=" + sha(raw).take(24) +
                    " · tag=" + raw.take(8).joinToString("") { "%02x".format(it) },
                -1,
            )
        )

        val status = runCatching { Native.unpackStatus(assets) }.getOrElse { "native unpack threw: $it" }
        val unpacked = status.startsWith("decrypted")
        out.add(
            ProbeResult(
                "dex.unpack", "native decrypt of the hidden DEX",
                if (unpacked) Verdict.CLEAN else Verdict.DETECTED,
                status, -1,
            )
        )

        if (unpacked && hiddenLoader == null) loadHidden()
        out.add(
            ProbeResult(
                "dex.loaded", "hidden class resolvable in this process",
                if (hiddenLoader != null) Verdict.CLEAN else Verdict.DETECTED,
                hiddenBanner, -1,
            )
        )
        return out
    }

    private fun loadHidden() {
        val dex = runCatching { Native.unpack(assets) }.getOrNull()
        if (dex == null) { hiddenBanner = "unpack returned null"; return }
        try {
            val loader = InMemoryDexClassLoader(ByteBuffer.wrap(dex), classLoader)
            val c = loader.loadClass("id.nikko.rasplab.hidden.Vault")
            hiddenBanner = c.getDeclaredMethod("banner").invoke(null) as String
            hiddenLoader = loader
        } catch (t: Throwable) {
            hiddenBanner = "load failed: $t"
        } finally {
            // the plaintext DEX does not stay in the heap any longer than the
            // class loader needs it
            java.util.Arrays.fill(dex, 0)
        }
    }

    override fun revealFlag(results: List<ProbeResult>): String {
        val gate = Native.gate()
        if (hiddenLoader == null) loadHidden()
        val loader = hiddenLoader
            ?: return "LOCKED · gate=0x%016x · the hidden DEX never decrypted, so there is no code to ask"
                .format(gate)
        return try {
            val c = loader.loadClass("id.nikko.rasplab.hidden.Vault")
            val m = c.getDeclaredMethod("reveal", java.lang.Long.TYPE, String::class.java)
            // the native gate is also what the hidden class checks: two locks,
            // one key
            m.invoke(null, gate, Native.flag().takeIf { it.startsWith("RASPLAB{") }?.let { "native-ok" } ?: "native-locked") as String
        } catch (t: Throwable) {
            "hidden dex threw: $t"
        }
    }

    private fun sha(b: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
}
