pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // Talsec freeRASP Community
        maven { url = uri("https://nexus3-public.monetplus.cz/repository/ahead-talsec-free-rasp") }
        // transitive: com.github.fingerprintjs:fingerprint-android
        maven { url = uri("https://jitpack.io") }
    }
}

rootProject.name = "rasp-lab"

include(":app01-talsec-free")
include(":app02-talsec-hardened")
include(":app03-javaguard")
include(":app04-portprobe")
include(":app05-mapscan")
include(":app06-threadscan")
include(":app07-svcguard")
include(":app08-integrity")
include(":app09-antidbg")
include(":app10-dexcrypt")
include(":app11-fortress")

// reaction apps: the protection is what happens AFTER detection
include(":app12-tripwire")
include(":app13-deadman")
include(":app14-slowburn")
include(":app15-devguard")

// basic frida capability demo: a version gate and nothing else
include(":app16-versiongate")

// the shapes a commercial product has and a one-technique lab app does not
include(":app17-packer")
include(":app18-earlyjni")
include(":app19-chain")
include(":app20-oracle")
