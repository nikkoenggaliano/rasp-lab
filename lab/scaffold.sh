#!/usr/bin/env bash
# scaffold.sh <module-dir> <pkg-suffix> <app-label> [native-lib-name] [extra-deps-file]
set -e
L="$(cd "$(dirname "$0")" && pwd)"
MOD="$1"; PKG="$2"; LABEL="$3"; NATIVE="${4:-}"; DEPS="${5:-}"
NS="id.nikko.rasplab.$PKG"
D="$L/$MOD"
mkdir -p "$D/src/main/kotlin/id/nikko/rasplab/$PKG" "$D/src/main/res/values"
[ -n "$NATIVE" ] && mkdir -p "$D/src/main/cpp"

NDKBLOCK=""
EXTERNAL=""
if [ -n "$NATIVE" ]; then
NDKBLOCK='        externalNativeBuild { cmake { cppFlags += listOf("-std=c++17", "-fno-rtti", "-fno-exceptions", "-fvisibility=hidden", "-Os") ; arguments += listOf("-DANDROID_STL=none") } }'
EXTERNAL='    externalNativeBuild { cmake { path = file("src/main/cpp/CMakeLists.txt"); version = "3.22.1" } }'
fi

EXTRA_DEPS=""
[ -n "$DEPS" ] && EXTRA_DEPS="$(cat "$DEPS")"

cat > "$D/build.gradle.kts" <<EOF
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "$NS"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "$NS"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        ndk { abiFilters += listOf("arm64-v8a") }
$NDKBLOCK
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
$EXTERNAL
}

dependencies {
$EXTRA_DEPS
}

// name the output apk predictably
androidComponents {
    onVariants { v ->
        v.outputs.forEach { o ->
            (o as? com.android.build.api.variant.impl.VariantOutputImpl)?.outputFileName?.set("$MOD-\${v.buildType}.apk")
        }
    }
}
EOF

cat > "$D/src/main/res/values/strings.xml" <<EOF
<resources>
    <string name="app_name">$LABEL</string>
</resources>
EOF

cat > "$D/src/main/AndroidManifest.xml" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <uses-permission android:name="android.permission.INTERNET" />

    <application
        android:label="@string/app_name"
        android:extractNativeLibs="true"
        android:allowBackup="false"
        android:theme="@android:style/Theme.Material.NoActionBar">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
EOF
echo "scaffolded $MOD -> $NS"
