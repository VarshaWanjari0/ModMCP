plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.modmcp.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.modmcp.app"
        minSdk = 29 // Android 10+
        targetSdk = 34
        versionCode = 110
        versionName = "1.1.0"

        ndk {
            abiFilters += "arm64-v8a"
        }
        resourceConfigurations += listOf("en")
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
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
        buildConfig = false
    }

    packaging {
        jniLibs {
            // Unpack arm64 native engines to nativeLibraryDir so dlopen/rpath $ORIGIN works cleanly on Android 10+
            useLegacyPackaging = true
        }
        resources {
            excludes += listOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "META-INF/DEPENDENCIES"
            )
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.documentfile:documentfile:1.0.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Full binary XML + resources.arsc engine (replaces aapt2 completely)
    implementation("io.github.reandroid:ARSCLib:1.4.0")

    // Full DEX / Smali / Baksmali engine
    implementation("com.android.tools.smali:smali:3.0.10")
    implementation("com.android.tools.smali:smali-baksmali:3.0.10")
    implementation("com.android.tools.smali:smali-dexlib2:3.0.10")
    implementation("com.google.guava:guava:31.1-android")

    // Official APK signer + verifier (v1 + v2 + v3)
    implementation("com.android.tools.build:apksig:7.4.2")

    // Lightweight JADX engine for isolated 1-4 class DEX -> Java decompilation
    implementation("io.github.skylot:jadx-core:1.5.1")
    implementation("io.github.skylot:jadx-dex-input:1.5.1") {
        exclude(group = "com.android.tools.smali")
        exclude(group = "com.google.guava", module = "guava")
    }
    implementation("org.slf4j:slf4j-nop:2.0.16")
}
