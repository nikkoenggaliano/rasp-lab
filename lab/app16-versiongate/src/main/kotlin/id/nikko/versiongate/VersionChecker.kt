package id.nikko.versiongate

/**
 * The entire "protection" of this app, on purpose.
 *
 * Everything is a METHOD, not a field. In Kotlin a `const val` read from
 * another class gets inlined at the call site by the compiler, so there is
 * nothing left at runtime for Frida to replace. A method call survives into
 * the dex as an invoke, and an invoke is something you can intercept.
 */
class VersionChecker {

    fun getInstalledVersion(): Int = INSTALLED

    fun getRequiredVersion(): Int = REQUIRED

    fun isUpdateRequired(): Boolean = getInstalledVersion() < getRequiredVersion()

    companion object {
        private const val INSTALLED = 1330
        private const val REQUIRED  = 1337
    }
}
