plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
}

// Collect every release APK into ../dist for easy adb install
val dist = rootProject.layout.projectDirectory.dir("../dist")
tasks.register<Copy>("collectApks") {
    subprojects.forEach { sp ->
        // Gradle cannot infer that this reads packageRelease's output, and since
        // 8.x an undeclared dependency is a hard failure, not a warning.
        dependsOn("${sp.path}:assembleRelease")
        from(sp.layout.buildDirectory.dir("outputs/apk/release")) {
            include("*.apk")
        }
    }
    into(dist)
    eachFile { path = name }
    includeEmptyDirs = false
}
