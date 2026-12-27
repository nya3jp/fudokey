# FudoKey — A Device-Bound Passkey Provider for Android: Requirements and Design Overview

| Item | Value |
|---|---|
| Project name | FudoKey (Japanese *fudō*, "immovable": a key that never leaves the device; also a pun on FIDO) |
| Display name | FudoKey (shown in the selector UI of Credential Manager; may be changed) |
| applicationId | `jp.nya3.fudokey` (**must not be changed**; see S-11) |

## 0. Purpose

Implement a FIDO2/WebAuthn passkey provider that is self-contained on a single Android device. When signing in to important sites with Chrome for Android, passkey authentication is done with nothing but the device's biometrics.

- Private keys are generated and held in the Android Keystore (StrongBox for ES256 where available, otherwise the TEE) and **never leave the device** (no sync, backup, or export)
- Implemented with the Credential Provider API of Credential Manager (Android 14+)
- The only intended user is the developer. Not distributed through Play (sideloaded)

### Non-goals (not implemented)

- Saving or autofilling passwords
- Calls from native Android apps (through Digital Asset Links)
- Browsers other than Chrome
- Hybrid (caBLE / signing in to a PC with a QR code)
- Sync, backup, export, import, or migration of credentials
- Fallback to a PIN or the device credential

## 1. Platform Requirements

| Item | Value |
|---|---|
| Language | Kotlin (coroutines allowed) |
| minSdk | 34 (Android 14) |
| targetSdk / compileSdk | Latest stable |
| Main dependencies | `androidx.credentials` (including the provider), `androidx.biometric`, Room, kotlinx.serialization |
| CBOR | No external library; implement a minimal encoder in-house (encoding only, canonical order) |
| Permissions | **Do not declare `INTERNET`**. No other dangerous permissions are needed either |

## 2. Functional Requirements

### 2.1 Creating a passkey (equivalent to navigator.credentials.create)

- F-C1: Create a key for the first of ML-DSA-87 (alg = -50), ML-DSA-65 (-49), ES384 (-35) and ES256 (-7) that `pubKeyCredParams` contains and the device supports, regardless of the order of `pubKeyCredParams`. If there is none, return NotSupportedError. ML-DSA needs Android 17 and KeyMint 5 (`FEATURE_HARDWARE_KEYSTORE` >= 500).
- F-C2: If `excludeCredentials` contains a credentialId stored for the same rpId, return InvalidStateError (and return no entry in the Begin phase).
- F-C3: Always store the credential as a discoverable credential (resident key), regardless of `residentKey` / `requireResidentKey`.
- F-C4: If a credential already exists for the same (rpId, userHandle), replace it by deleting the old credential (the Keystore key and the DB row) after the new one is created successfully.
- F-C5: Always perform biometric authentication (UV), regardless of `userVerification`.
- F-C6: Attestation is always `none`.
- F-C7: Return `credProps: { rk: true }` in `clientExtensionResults`. Ignore all other extensions.

### 2.2 Authenticating with a passkey (equivalent to navigator.credentials.get)

- F-G1: In the Begin phase, return the credentials matching the requested rpId as `PublicKeyCredentialEntry`. If `allowCredentials` is not empty, narrow them down further to that set.
- F-G2: After the selection, sign only when biometric authentication succeeds.
- F-G3: Increment signCount by 1 on every authentication, and return the response **only after the commit to the DB succeeds**.
- F-G4: If the key has been invalidated (`KeyPermanentlyInvalidatedException`), return an error and show the credential as "invalidated" on the management screen.

### 2.3 Management screen

- A list of credentials (rpId, userName, creation time, last used time, signCount, algorithm, security level [StrongBox / TEE], invalidation state)
- Deleting a credential (deletes both the Keystore entry and the DB row, with a confirmation dialog; also requires biometric authentication before the deletion)
- A link to the screen that enables the provider (`CredentialManager.createSettingsPendingIntent()`)
- Specify this screen as the `settingsActivity` in `provider.xml`

## 3. Security Requirements (MUST)

- S-1 **Caller verification**: Call `CallingAppInfo.getOrigin(allowlistJson)` in every Create / Get operation (both in the Begin phase and after the selection). If it returns null, reject immediately (zero entries in Begin, an error after the selection). **Do not implement** computing an `android:apk-key-hash:` origin with `appInfoToOrigin()`.
- S-2 **Allowlist**: Bundle it as `assets/privileged_allowlist.json`. Its content is **only the entry for Chrome stable (`com.android.chrome`)**, extracted from the public allowlist of GPM (https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json). Do not fetch it at runtime.
- S-3 **clientDataHash**: Sign with the `clientDataHash` contained in the request. Do not assemble clientDataJSON or compute its hash in-house. Reject the request if `clientDataHash` is null.
- S-4 **Do not match the RP ID against the origin** (that is Chrome's responsibility, and doing it would break Related Origin Requests). Store and look up credentials strictly bound to the rpId.
- S-5 **Key generation parameters** (must not be changed):
  ```kotlin
  KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
      // The parameters of the algorithm: see the table below
      .setUserAuthenticationRequired(true)
      .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
      .setInvalidatedByBiometricEnrollment(true)
      .setUnlockedDeviceRequired(true)
      .setIsStrongBoxBacked(...)   // See the table below
      .build()
  ```

  | Algorithm | KeyPairGenerator | Curve | Digest | StrongBox |
  |---|---|---|---|---|
  | ML-DSA-87 | `ML-DSA-87` | - | - (not set) | false |
  | ML-DSA-65 | `ML-DSA-65` | - | - (not set) | false |
  | ES384 | `EC` | `secp384r1` | SHA-384 | false |
  | ES256 | `EC` | `secp256r1` | SHA-256 | true. Retry with false only on StrongBoxUnavailableException |

  StrongBox supports no curve but P-256, and no ML-DSA, so the keys of the other algorithms are in the TEE (D-024).

  After generation, read `KeyInfo.securityLevel` and record it in the DB. If it is `SECURITY_LEVEL_SOFTWARE` or `UNKNOWN`, delete the key and fail the creation.
- S-6 **Binding biometrics to the key**: Always sign through `BiometricPrompt.CryptoObject(Signature)`. Use only `setAllowedAuthenticators(BIOMETRIC_STRONG)` (`DEVICE_CREDENTIAL` is not allowed). Do not create any path that signs outside the authentication callback.
- S-7 **No backup**: `android:allowBackup="false"`. Exclude all domains in `dataExtractionRules` / `fullBackupContent`.
- S-8 **Logging**: Do not log the challenge, clientDataHash, userHandle, credentialId, or signature values. Disable the app's logs in release builds.
- S-9 **Never write** code that uses software keys (`KeyPairGenerator.getInstance("EC")` with anything other than AndroidKeyStore) or handles the bytes of a private key.
- S-10 Activities use `FLAG_SECURE`, and `exported` is kept to the minimum (check that the Activities launched by a PendingIntent from Credential Manager work with `exported=false`).
- S-11 **Do not change the applicationId `jp.nya3.fudokey` or the release signing key**. Keystore keys are tied to the app, so changing either makes it a different app and loses all registered passkeys. Debug builds get `applicationIdSuffix = ".debug"` so that they never mix with the production keys. Refactoring the namespace (Kotlin packages) is free, but treat it separately from the applicationId.

## 4. Architecture

```
app/
├─ provider/
│   ├─ PasskeyProviderService      // CredentialProviderService: the Begin phase (reads the DB only, no UI)
│   ├─ CreatePasskeyActivity       // After the selection: verify → generate a key → biometrics → respond
│   └─ GetPasskeyActivity          // After the selection: verify → sign with biometrics → respond
├─ security/
│   ├─ CallerVerifier              // A wrapper of getOrigin(allowlist). The only way to get the origin
│   ├─ KeystoreKeys                // Generation, lookup, deletion, KeyInfo
│   └─ BiometricSigner             // BiometricPrompt + CryptoObject as a suspend function
├─ webauthn/
│   ├─ RequestParser               // requestJson → data classes (only the needed fields)
│   ├─ AuthenticatorData           // rpIdHash / flags / signCount / attestedCredentialData
│   ├─ CoseKey                     // COSE_Key (EC2 and AKP)
│   ├─ SigningAlgorithm            // The supported algorithms and their order
│   ├─ AttestationObject           // fmt=none
│   ├─ Cbor                        // A minimal encoder
│   └─ ResponseJson                // Builds the JSON of Registration / Assertion
├─ data/
│   └─ CredentialDb (Room)         // CredentialEntity, Dao
└─ ui/
    └─ ManageActivity              // List, delete, link to enabling the provider
```

`webauthn/` is pure Kotlin with no Android dependencies, so that it can be tested with JVM unit tests.

### 4.1 Data model (CredentialEntity)

| Column | Type | Notes |
|---|---|---|
| credentialId | ByteArray (PK) | 32 bytes from SecureRandom |
| keystoreAlias | String | `"pk_" + base64url(credentialId)` |
| rpId | String | Indexed |
| userHandle | ByteArray | Unique constraint on (rpId, userHandle) |
| userName | String | |
| userDisplayName | String | |
| signCount | Long | 0 on creation |
| createdAt / lastUsedAt | Long | epoch millis |
| securityLevel | Int | The value from KeyInfo |
| invalidated | Boolean | |
| algorithm | Long | The COSE algorithm identifier. -7 for the credentials of version 1 of the DB |

The DB contains no secrets, so encrypting it is not required. It is still excluded from backups (S-7).

## 5. Processing Flows

### 5.1 Creation

1. **Begin** (Service): Receive `BeginCreatePublicKeyCredentialRequest`. Get the origin with `CallerVerifier` (an empty response if null) → parse requestJson → check F-C1 / F-C2 → return one `CreateEntry`.
2. **After the selection** (CreatePasskeyActivity): Get the request with `PendingIntentHandler.retrieveProviderCreateCredentialRequest()` → verify the origin again → check F-C1 / F-C2 again.
3. Generate a credentialId, and generate a key in the Keystore (S-5).
4. With `BiometricSigner`, sign dummy data (e.g. `"selftest" || clientDataHash`) using the Signature bound to the CryptoObject. This confirms both that the key is usable and that UV happened. On failure, delete the key and return an error.
5. Assemble authenticatorData (flags = UP|UV|AT = `0x45`, signCount = 0) → assemble attestationObject (fmt = none).
6. Save to the DB (the replacement of F-C4 happens in the same transaction, and the old key is deleted after the commit).
7. Set `CreatePublicKeyCredentialResponse(registrationJson)` with `PendingIntentHandler.setCreateCredentialResponse()` → finish with `RESULT_OK`.

### 5.2 Authentication

1. **Begin** (Service): Verify the origin → look up the credentials matching the rpId (F-G1) → return `PublicKeyCredentialEntry` (with the credentialId in an Intent extra).
2. **After the selection** (GetPasskeyActivity): Get the request → verify the origin again → get requestJson and clientDataHash from `GetPublicKeyCredentialOption` → look up the DB by credentialId. Check again that the rpId matches and, if allowCredentials is present, that the credential is in it.
3. Assemble authenticatorData (flags = UP|UV = `0x05`) with signCount incremented by 1.
4. `Signature.initSign(key)` (F-G4 if this throws `KeyPermanentlyInvalidatedException`) → `BiometricSigner` → `update(authenticatorData || clientDataHash)` → `sign()`.
5. Update signCount and lastUsedAt in the DB and commit (F-G3) → return the assertion JSON.

## 6. Binary and JSON Formats

### 6.1 authenticatorData

```
rpIdHash(32) = SHA-256(UTF-8(rpId))
flags(1)     : UP=0x01, UV=0x04, BE=0x08, BS=0x10, AT=0x40, ED=0x80
               Creation: 0x45 / Authentication: 0x05   * BE and BS are always 0
signCount(4) : big-endian uint32
[Creation only] attestedCredentialData:
  aaguid(16) : A random UUID fixed for the app (defined as a constant)
  credIdLen(2, BE) | credentialId | credentialPublicKey(COSE)
```

### 6.2 COSE_Key

For ES256 and ES384 (EC2), a canonical CBOR map (key order: 1, 3, -1, -2, -3):
`{1: 2, 3: alg, -1: crv, -2: x, -3: y}`

| Algorithm | alg | crv | Size of x and y |
|---|---|---|---|
| ES384 | -35 | 2 (P-384) | 48 bytes |
| ES256 | -7 | 1 (P-256) | 32 bytes |

Convert x and y, the affineX / affineY of `ECPublicKey.w`, to **unsigned, fixed-length** bytes of the size above (pad with leading zeros, and strip an extra leading 0x00).

For ML-DSA (AKP, RFC 9964), a canonical CBOR map (key order: 1, 3, -1):
`{1: 7, 3: alg, -1: pub}`

| Algorithm | alg | Size of pub | Size of a signature |
|---|---|---|---|
| ML-DSA-87 | -50 | 2592 bytes | 4627 bytes |
| ML-DSA-65 | -49 | 1952 bytes | 3309 bytes |

`pub` is the raw public key: the content of the bit string of the SPKI (RFC 9881). Check that the rest of the SPKI is exactly that of the algorithm.

### 6.3 attestationObject

A canonical CBOR map (key order: "fmt", "attStmt", "authData"):
`{"fmt": "none", "attStmt": {}, "authData": bytes}`

### 6.4 Signature

Use the output of AndroidKeyStore as is, as it matches the format of WebAuthn: ASN.1 DER for `SHA256withECDSA` (ES256) and `SHA384withECDSA` (ES384), and the raw signature for `ML-DSA-65` and `ML-DSA-87`.

### 6.5 Response JSON (all binary values are base64url without padding)

Registration:
```json
{
  "id": "<credId>", "rawId": "<credId>", "type": "public-key",
  "authenticatorAttachment": "platform",
  "response": {
    "clientDataJSON": "<PLACEHOLDER>",
    "attestationObject": "...",
    "authenticatorData": "...",
    "publicKey": "<SPKI DER>",
    "publicKeyAlgorithm": <alg>,
    "transports": ["internal"]
  },
  "clientExtensionResults": { "credProps": { "rk": true } }
}
```

Authentication:
```json
{
  "id": "<credId>", "rawId": "<credId>", "type": "public-key",
  "authenticatorAttachment": "platform",
  "response": {
    "clientDataJSON": "<PLACEHOLDER>",
    "authenticatorData": "...",
    "signature": "...",
    "userHandle": "..."
  },
  "clientExtensionResults": {}
}
```

`<PLACEHOLDER>` is a placeholder value as the Android documentation instructs, on the assumption that Chrome replaces it with the actual clientDataJSON (the value is verified in §9).

## 7. Error Handling

| Situation | What to return |
|---|---|
| The origin cannot be obtained | Begin: an empty response / after the selection: `CreateCredentialUnknownException` / `GetCredentialUnknownException` |
| A request without any supported algorithm | `CreatePublicKeyCredentialDomException(NotSupportedError)` |
| A match in excludeCredentials | `CreatePublicKeyCredentialDomException(InvalidStateError)` |
| The user cancels biometric authentication | `CreateCredentialCancellationException` / `GetCredentialCancellationException` |
| The key has been invalidated | `GetCredentialUnknownException` (set invalidated to true in the DB) |
| Neither StrongBox nor TEE is available | The creation fails |

Check the exact exception class names against the version of androidx.credentials in use.

## 8. Tests

### 8.1 JVM unit tests (`webauthn/`)

- CBOR encoder: the test vectors of RFC 8949 Appendix A (limited to the types in use)
- COSE_Key: fixed-length conversion when x / y starts with 0x00
- authenticatorData: field offsets and flags
- **Compatibility test**: Build a clientDataJSON in the test, and generate registration and authentication responses using its hash as clientDataHash (software keys on the JVM are fine, in test code only). Verify them with webauthn4j or Yubico java-webauthn-server, and check that they pass.

### 8.2 Device tests (manual checklist)

- [ ] Create on webauthn.io → sign in → signCount increases
- [ ] Creating again for the same user replaces the old credential
- [ ] The behavior of excludeCredentials / allowCredentials
- [ ] Cancelling and failing biometric authentication
- [ ] Enrolling an additional fingerprint invalidates the key, and the management screen reflects it
- [ ] No entry is shown when an app other than Chrome requests a passkey through Credential Manager
- [ ] Nothing is included in `adb backup` / cloud backups
- [ ] Works fully in airplane mode

## 9. Open Questions (verify during the implementation and report the results)

1. **The placeholder value of clientDataJSON**: Given that Chrome replaces it, which value is safe (e.g. base64url("{}"))? Check on a device that the clientDataJSON seen by the RP is correct.
2. **Single tap on Android 15** (`BiometricPromptData` + `cryptoObject`): Can a Signature that was `initSign`ed in the Begin phase (Service) be used as authenticated in the Activity after the selection? If not, keep showing BiometricPrompt in the Activity (the default of this design). **Do not work around it by extending the authentication validity (a timeout > 0 in `setUserAuthenticationParameters`).**
3. The certificate fingerprint of Chrome in the allowlist matches Chrome stable on a device.
4. Chrome accepts responses with BE=0 / BS=0 without problems.

## 10. Development Flow (for the agent)

### 10.1 Basic policy: proceed autonomously

- Do not stop working to ask a human questions or wait for approval. When you find an ambiguity in the specification or a point that needs a design decision, **decide it yourself and keep implementing**, record the decision, and report all of them together at the end.
- Priorities when in doubt:
  1. Meet the security requirements S-1 to S-11
  2. Keep the attack surface and the amount of code small
  3. Stay faithful to the primary sources (the Android documentation, the WebAuthn specification)
  4. Keep it easy to change later (reversibility)

### 10.2 Exception: invariants

- **S-1 to S-11 and the formats of §6 are not subject to autonomous changes.** When you hit a problem that conflicts with them, keep implementing with **the most conservative option** that still satisfies the invariants, and record the problem and the chosen approach as "Needs review".
- Do not implement anything that relaxes an invariant, even temporarily or only in debug builds.
- Leave a feature unimplemented if it cannot work while keeping the invariants (return an explicit error when it is called), and continue with other work.
- Do not perform irreversible operations: specifically, changing the applicationId or the signing configuration, or migrations that delete existing keys or credentials.

### 10.3 Decision log

Append the following items for each decision to `docs/DECISIONS.md`.

- ID (sequential from D-001) and date
- Context (what the problem was)
- Options considered
- Decision and rationale
- Reversibility (whether it can be changed later, and the cost of changing it)
- Category: **Needs review** (anything about `security/`, §6, or §9, or in tension with S-*) / **Informational** (everything else)

### 10.4 How to proceed

- Milestones:
  - M1: `webauthn/` (pure Kotlin) and JVM tests (including the compatibility test of §8.1)
  - M2: `security/` (Keystore, BiometricSigner, CallerVerifier)
  - M3: The provider Service and Activities
  - M4: The management screen
  - M5: Finishing (lint, release configuration, checking the backup exclusion)
- Commit each milestone with the build, unit tests, and lint all passing. Keep commits small, and write the related decision IDs in the messages.
- Do not move on while tests are failing. Do not make tests pass by disabling or deleting them.
- Dependencies may be added, with the reason written in the decision log.
- Use the official samples (the Android documentation / MyVault in identity-samples) **only as a reference for the structure of the flows**. The samples conflict with these requirements in using software keys, BE/BS = true, and not binding biometrics to the key, so do not reuse their cryptographic code.

### 10.5 What the agent cannot verify

- Assume that biometrics on a device, StrongBox, E2E with Chrome stable, and each item of §9 cannot be verified in the agent's environment. **Do not write "verified" based on guesses.**
- Implement these with the default design. Then create `docs/MANUAL_TEST.md`, which turns §8.2 and §9 into concrete procedures.
- If an emulator is available, you may do what is possible on it (e.g. emulating fingerprints with `adb emu finger touch`). Report what was checked on the emulator separately from what needs to be checked on a device.

### 10.6 Completion report

At the end of the work, report the following together.

1. What is implemented / not implemented (with the reasons for what is not)
2. The list of "Needs review" decisions (decision ID and a one-line summary)
3. The files a human should review, and the parts to look at in particular
4. The items that need to be checked on a device (with a reference to `docs/MANUAL_TEST.md`)
5. Known issues and TODOs

### 10.7 What a human reviews

All of `security/`, `AuthenticatorData`, `CoseKey`, `ResponseJson`, `AndroidManifest.xml`, the backup configuration, and the allowlist. Keep this code small and readable.

## References (primary sources)

- Integrate Credential Manager with your credential provider solution: https://developer.android.com/identity/sign-in/credential-provider
- Single tap passkey creation and sign-in: https://developer.android.com/identity/sign-in/single-tap-biometric
- WebAuthn Level 3: https://www.w3.org/TR/webauthn-3/
- GPM privileged apps allowlist: https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
