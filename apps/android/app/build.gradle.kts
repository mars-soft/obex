import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val externalBuildDir = System.getenv("OBEX_ANDROID_BUILD_DIR")
if (!externalBuildDir.isNullOrBlank()) {
    layout.buildDirectory.set(file(externalBuildDir))
}

android {
    namespace = "dev.obex.mobile"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.obex.mobile"
        minSdk = 28
        targetSdk = 35
        versionCode = 16
        versionName = "0.2.13"
    }

    val ksPath = System.getenv("OBEX_KEYSTORE_PATH")
    val ksPass = System.getenv("OBEX_KEYSTORE_PASSWORD")
    val keyAliasEnv = System.getenv("OBEX_KEY_ALIAS")
    val keyPass = System.getenv("OBEX_KEY_PASSWORD")
    val hasReleaseSigning = !ksPath.isNullOrBlank() && !ksPass.isNullOrBlank() && !keyAliasEnv.isNullOrBlank() && !keyPass.isNullOrBlank()

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(ksPath!!)
                storePassword = ksPass
                keyAlias = keyAliasEnv
                keyPassword = keyPass
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            ndk {
                abiFilters += "arm64-v8a"
            }
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
        dex {
            useLegacyPackaging = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

val obexCoreAar = System.getenv("OBEX_MOBILECORE_AAR")?.takeIf { it.isNotBlank() }?.let { file(it) }
    ?: file("libs/obexcore.aar")

dependencies {
    implementation(files(obexCoreAar))
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
