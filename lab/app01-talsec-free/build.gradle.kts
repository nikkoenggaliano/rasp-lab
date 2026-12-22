plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "id.nikko.rasplab.talsecfree"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "id.nikko.rasplab.talsecfree"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        ndk { abiFilters += listOf("arm64-v8a") }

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

}

dependencies {
    implementation("com.aheaditec.talsec.security:TalsecSecurity-Community:16.0.1")
}

// name the output apk predictably
androidComponents {
    onVariants { v ->
        v.outputs.forEach { o ->
            (o as? com.android.build.api.variant.impl.VariantOutputImpl)?.outputFileName?.set("app01-talsec-free-${v.buildType}.apk")
        }
    }
}
