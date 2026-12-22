plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "id.nikko.rasplab.packer"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "id.nikko.rasplab.packer"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        ndk { abiFilters += listOf("arm64-v8a") }
        externalNativeBuild { cmake { cppFlags += listOf("-std=c++17", "-fno-rtti", "-fno-exceptions", "-fvisibility=hidden", "-Os") ; arguments += listOf("-DANDROID_STL=none") } }
    }

    signingConfigs {
        create("lab") {
            storeFile = file("../keystore/rasplab.jks")
            storePassword = "rasplab"
            keyAlias = "rasplab"
            keyPassword = "rasplab"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isJniDebuggable = false
            signingConfig = signingConfigs.getByName("lab")
        }
        getByName("debug") {
            signingConfig = signingConfigs.getByName("lab")
        }
    }

    packaging { jniLibs { useLegacyPackaging = true } }

    sourceSets["main"].java.srcDir("../common/src/main/kotlin")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    externalNativeBuild { cmake { path = file("src/main/cpp/CMakeLists.txt"); version = "3.22.1" } }
}

dependencies {

}

// name the output apk predictably
androidComponents {
    onVariants { v ->
        v.outputs.forEach { o ->
            (o as? com.android.build.api.variant.impl.VariantOutputImpl)?.outputFileName?.set("app17-packer-${v.buildType}.apk")
        }
    }
}

// The payload is a build product, never a committed blob: regenerate it from
// lab/hidden-dex/Vault.java.tmpl on every build so the flag, the dex and the
// salt in MainActivity can never drift apart.
val buildHiddenDex = tasks.register<Exec>("buildHiddenDex") {
    val script = rootProject.file("../tools/build-hidden-dex.sh")
    val out = layout.projectDirectory.dir("src/main/assets")
    inputs.file(rootProject.file("hidden-dex/Vault.java.tmpl"))
    inputs.property("flag", "RASPLAB{app17_the_payload_was_on_disk_all_along}")
    outputs.file(out.file("payload.bin"))
    commandLine("bash", script.absolutePath, "app17",
        "RASPLAB{app17_the_payload_was_on_disk_all_along}", out.asFile.absolutePath)
}
tasks.named("preBuild") { dependsOn(buildHiddenDex) }
