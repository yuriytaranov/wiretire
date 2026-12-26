plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.wiretire.probe"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.wiretire.probe"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }

    flavorDimensions += "slot"
    productFlavors {
        create("appA") {
            dimension = "slot"
            applicationIdSuffix = ".a"
            resValue("string", "probe_app_name", "WT Probe A")
        }
        create("appB") {
            dimension = "slot"
            applicationIdSuffix = ".b"
            resValue("string", "probe_app_name", "WT Probe B")
        }
        create("appC") {
            dimension = "slot"
            applicationIdSuffix = ".c"
            resValue("string", "probe_app_name", "WT Probe C")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}
