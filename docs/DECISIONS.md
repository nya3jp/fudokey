# Decision Log

Records the decisions made during the implementation, following design.md §10.3. Decisions in the **Needs review** category need a review by a human.

## D-001 Make webauthn/ a separate Kotlin/JVM module (2026-10-31)

- Context: design §4 requires `webauthn/` to be pure Kotlin independent of Android, and testable on the JVM.
- Options: (a) Put it as a package in the app module, and avoid Android dependencies by convention. (b) Split it into a `:webauthn` module with `org.jetbrains.kotlin.jvm`.
- Decision: (b). The Android APIs are not on the classpath, so the build enforces the direction of the dependency. The app uses it with `implementation(project(":webauthn"))`.
- Reversibility: High. The package name (`jp.nya3.fudokey.webauthn`) is the same, so moving it back into the app only takes moving files.
- Category: Informational

## D-002 Versions of the toolchain and dependencies (2026-10-31)

- Context: design §1 asks for the "latest stable".
- Decision: AGP 9.4.1 (with built-in Kotlin), Kotlin 2.4.21, Gradle 9.8.1, compileSdk / targetSdk 37, minSdk 34. `androidx.credentials` 1.6.0 (the latest stable; 1.7.0 is alpha), `androidx.biometric` 1.1.0 (the latest stable; 1.2 / 1.4 are alpha only), Room 2.8.5 + KSP 2.3.13, kotlinx.serialization 1.12.0. The UI uses Jetpack Compose (BOM 2026.09.00) and Material 3. webauthn4j-core 0.31.11 is used for tests only (the compatibility test of §8.1).
- Rationale: Avoided alphas and chose the latest among the stable versions. webauthn4j has fewer dependencies than Yubico java-webauthn-server, and can verify responses in JSON as they are.
- Reversibility: High. Only `gradle/libs.versions.toml` needs to change.
- Category: Informational

## D-003 The placeholder of clientDataJSON is base64url("{}") = `e30` (2026-10-31)

- Context: design §6.5 / §9.1. The Android documentation only says to put a placeholder value so that parsing the JSON does not fail, and does not specify the value.
- Options: (a) An empty string. (b) `e30` (the base64url of `{}`). (c) Assemble a plausible clientDataJSON in-house.
- Decision: (b). It is valid base64url and decodes to valid JSON, so it is unlikely to break even an implementation that inspects the content. (c) violates S-3. (a) may hit an implementation that treats empty bytes as invalid.
- Reversibility: High. One line in `ResponseJson.CLIENT_DATA_JSON_PLACEHOLDER`.
- Verification: In the JVM tests, a test playing the role of Chrome replaces it with its own clientDataJSON and verifies the result with webauthn4j. Whether Chrome actually replaces it is **not verified** (MANUAL_TEST.md §9.1).
- Category: **Needs review** (§6, §9)

## D-004 How strictly to parse the request JSON (2026-10-31)

- Context: The design says to read only the needed fields, but does not decide how to handle missing or invalid values.
- Decision:
  - `rp.id` (creation) and `rpId` (authentication) are required, and an empty string is invalid, because Chrome always sets them. When they are omitted, they are not derived from the caller's origin (S-4: do not tie the origin to the rpId).
  - `user.id` is 1 to 64 bytes of base64url (WebAuthn §5.4.3). Anything out of the range is invalid.
  - An empty `pubKeyCredParams` is treated as not offering ES256 (in WebAuthn, using the default for an empty list is the client's responsibility, so it should already be filled in by the time it reaches the provider).
  - A credential descriptor whose `type` is not `public-key` is ignored as WebAuthn specifies, and its `id` is not decoded. If the `id` of a `public-key` descriptor is not base64url, the whole request is invalid.
  - A missing `user.name` / `user.displayName` becomes an empty string (they are used only for display).
  - An invalid request throws `InvalidRequestException`, and the caller rejects it.
- Reversibility: High.
- Category: Informational

## D-005 AAGUID (2026-10-31)

- Context: design §6.1 calls for "a random UUID fixed for the app".
- Decision: `cc904004-3273-4873-b802-46a65754e05e` (generated with `uuid.uuid4()`), defined in `AuthenticatorData.AAGUID`.
- Reversibility: It can be changed, but if an RP identifies authenticators by AAGUID, the authenticator before and after the change looks like different ones. It does not affect how registered credentials work.
- Category: **Needs review** (§6)
