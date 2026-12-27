// WebAuthn encoding and parsing, in pure Kotlin so that it is tested on the JVM (design §4).
plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.junit4)
    // Verifies the responses as a relying party does (design §8.1).
    testImplementation(libs.webauthn4j.core)
    // ML-DSA, which the JDK has only since version 24.
    testImplementation(libs.bouncycastle)
}
