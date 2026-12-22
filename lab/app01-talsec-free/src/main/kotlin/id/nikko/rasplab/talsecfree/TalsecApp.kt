package id.nikko.rasplab.talsecfree

import android.app.Application
import com.aheaditec.talsec_security.security.api.Talsec
import com.aheaditec.talsec_security.security.api.TalsecConfig

/**
 * freeRASP wants to be started as early as possible, from Application.onCreate,
 * so its own native library is loaded and its checks are running before any
 * Activity exists.
 *
 * Everything the SDK needs to know about the app it is defending is in this
 * one config object - which is also, from an attacker's point of view, the
 * single most interesting object in the process.
 */
class TalsecApp : Application() {

    override fun onCreate() {
        super.onCreate()

        val config = TalsecConfig.Builder(
            EXPECTED_PACKAGE_NAME,
            arrayOf(EXPECTED_SIGNING_CERT_SHA256_BASE64),
        )
            .watcherMail(WATCHER_MAIL)
            .supportedAlternativeStores(arrayOf("com.sec.android.app.samsungapps"))
            // prod(false) = dev mode. Keeps the SDK from reporting this device
            // to Talsec's backend, which is what you want in a lab: the point
            // here is to study the detectors, not to ship telemetry about a
            // researcher's handset to a third party.
            .prod(false)
            .build()

        Talsec.start(this, config)
        started = true
    }

    companion object {
        const val EXPECTED_PACKAGE_NAME = "id.nikko.rasplab.talsecfree"

        /** base64(SHA-256(signing cert)) of lab/keystore/rasplab.jks */
        const val EXPECTED_SIGNING_CERT_SHA256_BASE64 = "DDDs7AWLUs9AxsnrxJE5LTVUFzkztLEmVbh1HyU60k0="

        /** Deliberately a placeholder: freeRASP mails threat digests to this address. */
        const val WATCHER_MAIL = "rasplab@example.com"

        @Volatile var started = false
    }
}
