# Decision Log

Records the decisions made during the implementation, following DESIGN.md §10.3. Decisions in the **Needs review** category need a review by a human.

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

## D-006 Put only the release signature of Chrome in the allowlist (2026-10-31)

- Context: S-2. The `com.android.chrome` entry in the allowlist of GPM has two certificate fingerprints, `release` and `userdebug`.
- Options: (a) Put the entry as it is. (b) Keep only the `release` signature.
- Decision: (b). `userdebug` is the key of Chrome's development builds, not Chrome stable. `androidx.credentials` itself also ignores `userdebug` signatures unless the device runs a userdebug build (`PrivilegedApp.extractPrivilegedApps`), so on a device with a user build the behavior is the same as (a). (b) makes the intent explicit in the file and minimizes the attack surface.
- Source and date: https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json (fetched on 2026-10-31). The `release` fingerprint is `F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83`. Checked with `apksigner` that it matches the signing certificate of Chrome 145.0.7632.218 on the emulator (not yet checked against Chrome stable on a device, §9.3).
- The content is pinned by `AllowlistAssetTest` (JVM).
- Reversibility: High. Only the asset and the test need to change.
- Category: **Needs review** (S-2)

## D-007 Handling the exceptions of `CallingAppInfo.getOrigin()` (2026-10-31)

- Context: S-1 says to "reject immediately if null", but `getOrigin()` in `androidx.credentials` 1.6.0 throws `IllegalStateException` instead of returning null when an origin is set and the caller is not in the allowlist (checked in the source). It throws `IllegalArgumentException` if the allowlist is invalid JSON.
- Decision: `CallerVerifier.verifiedOrigin()` converts `IllegalStateException` into null (rejection). `IllegalArgumentException` means a defect in the bundled asset (a programming error), so it is not swallowed and crashes the app. It also returns null when `callingAppInfo` is null.
- Verification: `CallerVerifierTest` (an instrumented test on the emulator), using the real `SigningInfo` of this app, checks each case: a caller in the allowlist, no origin, a different certificate, a package not in the allowlist, null, and an app with a different signature claiming to be Chrome.
- Reversibility: High.
- Category: **Needs review** (`security/`)

## D-008 Return no entry for requests that fail in the Begin phase (2026-10-31)

- Context: The table of design §7 says to return NotSupportedError for requests without ES256, but returning an error in the Begin phase may also drag down the responses of the other providers in Credential Manager (GPM and others). F-C2 explicitly says to return no entry in the Begin phase.
- Decision: In the Begin phase (Service), return an empty response in any of these cases: the origin cannot be verified, `clientDataHash` is null, the JSON is invalid, ES256 is missing, or excludeCredentials matches. The DOM exceptions of §7 (NotSupportedError / InvalidStateError) are returned when the check is repeated in the Activity after the selection and matches. Only unexpected exceptions, such as a failure to read the DB, become errors in the Begin phase.
- Reversibility: High.
- Category: Informational

## D-009 Do not offer invalidated credentials for authentication (2026-10-31)

- Context: F-G4. An invalidated key cannot sign, so an entry for it would always fail after the selection.
- Decision: Exclude credentials with `invalidated = true` in the Begin phase. The management screen shows them as "Invalidated", and they can be deleted. The check of excludeCredentials (F-C2) treats invalidated credentials as existing (because they are registered as far as the RP can tell).
- Reversibility: High.
- Category: Informational

## D-010 Verify the self-test signature at creation with the public key (2026-10-31)

- Context: Step 4 of design §5.1 says to "confirm both that the key is usable and that UV happened" by signing dummy data.
- Decision: Sign `"selftest" || clientDataHash` with biometric authentication, then verify that signature with the generated public key (`Signature.initVerify(publicKey)`). This is only a verification with the public key, so it does not fall under S-9. On failure, delete the key and fail the creation.
- Reversibility: High.
- Category: **Needs review** (adjacent to `security/`, S-6)

## D-011 Detect invalidated keys every time the management screen opens (2026-10-31)

- Context: The checklist of §8.2 requires that "enrolling an additional fingerprint invalidates the key, and the management screen reflects it". With F-G4 alone, the management screen does not reflect it until an authentication fails.
- Decision: In `ManageActivity.onResume`, try `Signature.initSign()` for each credential that is not invalidated (`KeystoreKeys.isUsable`), and set `invalidated` to true in the DB on `KeyPermanentlyInvalidatedException` or a missing key. Even for a key that requires authentication, `initSign` itself succeeds without authentication, and nothing is signed. An unexpected exception, such as the Keystore being busy, is not judged as an invalidation (it is checked again next time).
- Reversibility: High. Removing the call returns to the behavior of F-G4 alone.
- Category: **Needs review** (`security/KeystoreKeys`)

## D-012 Update signCount with compare-and-set (2026-10-31)

- Context: F-G3. If two authentications run concurrently with the same credential, they may report the same signCount.
- Decision: Update with `UPDATE ... WHERE credentialId = ? AND signCount = <the value read>`, and return the response only when exactly one row is updated. Zero rows (a concurrent update or deletion) is an error. Once signCount reaches 2^32 - 1, further authentications are errors (because it does not fit in the 4 bytes of authenticatorData; it is never reached in practice).
- Reversibility: High.
- Category: Informational

## D-013 Do not recreate the Activities after the selection on configuration changes (2026-10-31)

- Context: The Activities after the selection hold a BiometricPrompt and a Keystore operation. If they are recreated by a rotation or the like, that intermediate state cannot be carried over.
- Decision: Declare `android:configChanges` on `CreatePasskeyActivity` / `GetPasskeyActivity` to prevent recreation. If the process is killed and the Activity is recreated (`savedInstanceState != null`), respond with a cancellation.
- Reversibility: High.
- Category: Informational

## D-014 Check the type of the biometric authentication result (2026-10-31)

- Context: S-6. `setAllowedAuthenticators(BIOMETRIC_STRONG)` alone already disallows the device credential, but the result can also be checked as defense in depth.
- Decision: In `onAuthenticationSucceeded`, fail unless `authenticationType == AUTHENTICATION_RESULT_TYPE_BIOMETRIC`. Sign only inside the success callback. On `onAuthenticationFailed` (a single attempt with a non-matching finger), do not close the prompt, and wait for a retry (the official sample finishes here, but then the user cannot retry).
- Reversibility: High.
- Category: **Needs review** (`security/`, S-6)

## D-015 Remove the `USE_FINGERPRINT` permission from the manifest (2026-10-31)

- Context: `androidx.biometric` declares `USE_FINGERPRINT` for `FingerprintManager` below API 28. It is not used with minSdk 34.
- Decision: Remove it with `tools:node="remove"`. The remaining permissions are only `USE_BIOMETRIC` and `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` declared by `androidx.core` (a signature permission private to this app). There is no `INTERNET` (checked with `dumpsys package` on the emulator).
- Reversibility: High.
- Category: **Needs review** (`AndroidManifest.xml`)

## D-016 The configuration of the release build (2026-10-31)

- Context: S-8, S-11.
- Decision:
  - Do not set a `signingConfig` for release. The signing key is managed by the owner, and cannot be changed once used (S-11). The build outputs `app-release-unsigned.apk`, and the owner signs it with their own key using `apksigner`.
  - Enable R8 (`isMinifyEnabled` / `isShrinkResources`), and strip calls to `android.util.Log` in `proguard-rules.pro`. In addition, the app logs only through `AppLog`, which outputs only when `BuildConfig.DEBUG`. Logs get only fixed messages and exceptions, never values such as the challenge (S-8).
  - Debug builds use `applicationIdSuffix = ".debug"` (S-11).
- Verification: Installed a copy of the release APK, signed with the debug key for verification, on the emulator, and checked that parsing requests still works after R8 and that the app logs nothing. Uninstalled it after the check. The signing in the build configuration was not changed.
- Reversibility: High, except for the signing key.
- Category: **Needs review** (S-8, S-11)

## D-017 Do E2E on the emulator with a local RP (2026-10-31)

- Context: §8.2 lists checks on webauthn.io, but registering an account on a real site from the agent's environment was denied by its permissions.
- Decision: Create `tools/local-rp/` (a static Python server and a single HTML page), and expose it at `http://localhost:8765` on the emulator with `adb reverse`. localhost is a secure context, so WebAuthn works. The page performs the same verification as an RP server (the type / challenge / origin of clientDataJSON, rpIdHash, flags, signCount, the COSE key matching the SPKI, credProps, the signature) with WebCrypto in the browser, and appends the results to `results.jsonl`. The same procedure works on a device. The checks on webauthn.io stay in MANUAL_TEST.md.
- Reversibility: High. It is a development tool and is not part of the app.
- Category: Informational

## D-018 The Keystore of the emulator is a software implementation, so creation always fails (2026-10-31)

- Context: S-5 requires deleting keys with `SECURITY_LEVEL_SOFTWARE` / `UNKNOWN` and failing the creation. The `KeyInfo.securityLevel` of a key generated on the emulator (the Google Play image of Android 37) was 0 (SOFTWARE).
- Decision: Do not relax S-5 (not even only in debug builds, §10.2). E2E on the emulator stops at the key generation, and Chrome gets `CreateCredentialUnknownException("Cannot create a key in secure hardware.")`. This counts as confirmation that S-5 works correctly. Biometrics and signing, the authentication flow, signCount, the replacement, and the invalidation are checked on a device (MANUAL_TEST.md). No path that allows software keys and no test injection point is created for testing on the emulator.
- Reversibility: Not applicable (an invariant).
- Category: **Needs review** (in tension with S-5)

## D-019 Do not implement the single tap of §9.2 (2026-10-31)

- Context: §9.2. Whether a Signature `initSign`ed in the Begin phase with `BiometricPromptData` + `cryptoObject` of Android 15 can be used as authenticated in the Activity after the selection needs to be verified on a device.
- Decision: Implemented the default design (showing BiometricPrompt in the Activity after the selection). `setBiometricPromptData` is not called. The timeout of `setUserAuthenticationParameters` stays 0.
- Not verified: Whether single tap can be used while satisfying S-6 (MANUAL_TEST.md §9.2 has the procedure to verify it).
- Reversibility: High. Introducing it would be a change confined to the Service and `GetPasskeyActivity`.
- Category: **Needs review** (§9)

## D-020 UI and strings (2026-10-31)

- Decision: The management screen uses Jetpack Compose (Material 3). The strings are in English only (`values/strings.xml`). The Activities after the selection use a transparent theme and show only the BiometricPrompt.
- Reversibility: High. Adding `values-ja` localizes it into Japanese.
- Category: Informational

## D-021 The order of deletion, and orphaned keys that may remain (2026-10-31)

- Context: The Keystore and the DB cannot be in a single transaction.
- Decision: Deleting from the management screen goes "biometric authentication → delete the DB row → delete the Keystore key". Creation goes "generate the key → self-test → save to the DB", and deletes the key if anything fails before the save. In both, if the process is killed midway, a key without a DB row (an orphaned key) may remain. Orphaned keys are never used, and no secret leaves the device, so no automatic cleanup is implemented (to avoid adding more code that deletes existing keys).
- Reversibility: High. If a cleanup is needed, code that enumerates the `pk_` aliases missing from the DB and deletes them can be added later.
- Category: Informational

## D-022 Change the display name to FudoKey (2026-10-31)

- Context: On the owner's instruction, the display name was changed from Fudo to FudoKey (the "Display name" in the table of DESIGN.md is also updated).
- Decision: Changed `app_name` (the launcher, the provider list in the device settings, the UI of Credential Manager, the title of the management screen), and the name in the documents and the local RP. The applicationId (`jp.nya3.fudokey`), the namespace, the theme name (`Theme.Fudo`), `FudoTheme`, and the log tag (`Fudo`) are identifiers that are never displayed, so they are not changed.
- Reversibility: High. The display name does not affect registered credentials or keys.
- Category: Informational

## D-023 Rename the internal identifiers to FudoKey (2026-11-01)

- Context: Before the repository is published, the identifiers that D-022 left as Fudo would read as a different name to people reading the source.
- Decision: Renamed the theme (`Theme.Fudo` → `Theme.FudoKey`), `FudoTheme` (→ `FudoKeyTheme`), the log tag (→ `FudoKey`), and the project name in DESIGN.md. The applicationId and the namespace stay as they are (S-11).
- Reversibility: High. None of them affects registered credentials or keys.
- Category: Informational

## D-024 Prefer ES384, with P-384 keys in the TEE (2026-12-13)

- Context: On the owner's instruction, support ES384 and prefer it whenever the RP offers it. This changes F-C1, S-5, and §6.2 / §6.4 / §6.5, which are invariants (§10.2), so the owner made the decision.
- Options: For choosing the algorithm: (a) the rule of WebAuthn §6.3.2 (authenticatorMakeCredential), the first item of `pubKeyCredParams` that the authenticator supports; (b) ES384 whenever it is offered, whatever the order. For where to keep ES384 keys: (c) StrongBox, which is not possible: `AndroidKeyStoreKeyPairGeneratorSpi.checkValidKeySize()` throws `InvalidAlgorithmParameterException` in `initialize()` for any StrongBox EC key that is not 256 bits, and the KeyMint HAL says that StrongBox implementations "must support P_256 and no other curves" (both checked in AOSP main on 2026-12-13); (d) the TEE, which must support P-224, P-256, P-384, and P-521.
- Decision: (b) and (d). (b) departs from the order of the RP, but the RP lists only algorithms that it verifies. ES256 keys are created as before: StrongBox first, then the TEE. The algorithm is stored per credential (`CredentialEntity.algorithm`, DB version 2). The automatic migration from version 1 adds the column with the default -7, so the existing credentials stay ES256 and keep working. Registering the same user again on an RP that offers ES384 replaces an ES256 credential with an ES384 one (F-C4).
- Consequence: ES384 credentials are in the TEE even on devices with StrongBox. If the TEE is compromised, the private key of a TEE key can be extracted, while a StrongBox key can at most be used on the device. The management screen shows the algorithm next to the security level of each credential.
- Not verified: That Chrome on a device accepts the registration and assertion responses of ES384, that the TEE of a device creates P-384 keys at `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`, and the migration on a device (MANUAL_TEST.md §1 items 11 and 12; `CredentialDbMigrationTest` is an instrumented test, compiled but not run). The responses are verified with webauthn4j in the JVM tests for both algorithms.
- Reversibility: Medium. Going back to preferring ES256 is a change to the order of `CredentialAlgorithm`. ES384 credentials already created stay ES384 in the TEE until they are registered again, and the column must stay, since migrations must keep every credential.
- Category: **Needs review** (`security/`, §6, S-5)
