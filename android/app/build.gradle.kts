plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val wiretireVersion: String = (findProperty("wiretireVersion") as String?)
    ?.trim()
    ?.takeIf { it.isNotEmpty() }
    ?: System.getenv("WIRETIRE_VERSION")?.trim()?.takeIf { it.isNotEmpty() }
    ?: rootProject.file("../VERSION").readText().trim()

fun computeAndroidVersionCode(semVer: String): Int {
    val clean = semVer.removePrefix("v").removePrefix("V").substringBefore('+').substringBefore('-')
    val parts = clean.split('.')
    require(parts.size == 3) { "Invalid SemVer '$semVer' in VERSION (expected MAJOR.MINOR.PATCH)" }
    val major = parts[0].toInt()
    val minor = parts[1].toInt()
    val patch = parts[2].toInt()
    require(major >= 0 && minor in 0..999 && patch in 0..999) {
        "SemVer components out of range for Android versionCode: $semVer"
    }
    val code = major * 1_000_000 + minor * 1_000 + patch
    require(code >= 1) { "Computed Android versionCode must be >= 1 (got $code for $semVer)" }
    return code
}

val wiretireVersionCode: Int = computeAndroidVersionCode(wiretireVersion)
val wiretireDefaultUpdateUrl: String = (findProperty("wiretireUpdateUrl") as String?)
    ?.trim()
    ?.takeIf { it.isNotEmpty() }
    ?: System.getenv("WIRETIRE_UPDATE_URL")?.trim()?.takeIf { it.isNotEmpty() }
    ?: "https://yuriytaranov.github.io/wiretire/release.json"

val releaseKeystorePath: String? = System.getenv("WIRETIRE_ANDROID_KEYSTORE")?.trim()?.takeIf { it.isNotEmpty() }
val releaseKeystorePassword: String? = System.getenv("WIRETIRE_ANDROID_KEYSTORE_PASSWORD")
val releaseKeyAlias: String = System.getenv("WIRETIRE_ANDROID_KEY_ALIAS")?.trim()?.takeIf { it.isNotEmpty() } ?: "wiretire"
val releaseKeyPassword: String? = System.getenv("WIRETIRE_ANDROID_KEY_PASSWORD") ?: releaseKeystorePassword
val hasReleaseSigning: Boolean = releaseKeystorePath != null &&
    file(releaseKeystorePath).isFile &&
    !releaseKeystorePassword.isNullOrEmpty()

val wantsReleaseArtifact: Boolean = gradle.startParameter.taskNames.any { task ->
    task.contains("assembleRelease", ignoreCase = true) ||
        task.contains("bundleRelease", ignoreCase = true) ||
        task.contains("packageRelease", ignoreCase = true)
}
if (wantsReleaseArtifact && !hasReleaseSigning) {
    throw GradleException(
        "Android release signing keystore is not configured. " +
            "Run 'make android-release-keygen' once (creates a 60-year keystore outside the repo in ~/.config/wiretire-release/) " +
            "or export WIRETIRE_ANDROID_KEYSTORE and WIRETIRE_ANDROID_KEYSTORE_PASSWORD."
    )
}

android {
    namespace = "com.wiretire.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.wiretire.android"
        minSdk = 26
        targetSdk = 35
        versionCode = wiretireVersionCode
        versionName = wiretireVersion

        buildConfigField(
            "String",
            "DEFAULT_UPDATE_URL",
            "\"${wiretireDefaultUpdateUrl.replace("\\", "\\\\").replace("\"", "\\\"")}\""
        )

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
        }
    }
    packaging {
        jniLibs {
            // Uncompressed 16 KiB-aligned native libraries inside APK for Android 15+/16+/17 16 KiB page support.
            useLegacyPackaging = false
        }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("com.google.zxing:core:3.5.3")
    implementation("androidx.camera:camera-core:1.4.1")
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")

    testImplementation(platform("androidx.compose:compose-bom:2024.10.01"))
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
