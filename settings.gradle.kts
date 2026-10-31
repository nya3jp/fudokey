pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "fudokey"

// Pure Kotlin WebAuthn encoding, without Android dependencies, so that it is tested on the JVM.
include(":webauthn")

include(":app")
