plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "id.nikko.versiongate"
    compileSdk = 35

    defaultConfig {
        applicationId = "id.nikko.versiongate"
        minSdk = 26
        targetSdk = 35
        versionCode = 1330
        versionName = "1.3.30"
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
            signingConfig = signingConfigs.getByName("lab")
        }
        getByName("debug") {
            signingConfig = signingConfigs.getByName("lab")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

androidComponents {
    onVariants { v ->
        v.outputs.forEach { o ->
            (o as? com.android.build.api.variant.impl.VariantOutputImpl)
                ?.outputFileName?.set("app16-versiongate-${v.buildType}.apk")
        }
    }
}
