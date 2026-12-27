plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

android {
    namespace = "jp.nya3.fudokey"
    compileSdk = 37

    defaultConfig {
        // Never change: the Keystore keys belong to the app, so another ID loses every passkey (S-11).
        applicationId = "jp.nya3.fudokey"
        minSdk = 34
        targetSdk = 37
        versionCode = 1
        versionName = "0.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        debug {
            // Keeps the keys and credentials of debug builds apart from those of release builds (S-11).
            applicationIdSuffix = ".debug"
        }
        release {
            // No signing config: the release key is the owner's, and must never change (S-11).
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    // MigrationTestHelper reads the schemas from the assets of the tests.
    sourceSets.getByName("androidTest").assets.directories.add("$projectDir/schemas")

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
    }
}

kotlin {
    compilerOptions { allWarningsAsErrors.set(true) }
}

ksp {
    // Exported so that future versions can write migrations that keep the credentials.
    arg("room.schemaLocation", "$projectDir/schemas")
}

dependencies {
    implementation(project(":webauthn"))

    implementation(libs.credentials)
    implementation(libs.biometric)
    implementation(libs.fragment.ktx)
    implementation(libs.room.runtime)
    implementation(libs.room.ktx)
    ksp(libs.room.compiler)

    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
    implementation(libs.lifecycle.runtime.compose)

    testImplementation(libs.junit4)

    androidTestImplementation(libs.junit4)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.room.testing)
}
