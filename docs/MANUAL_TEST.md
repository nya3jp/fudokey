# Manual Test Procedures

Turns DESIGN.md §8.2 and §9 into procedures to run on a device. The "Emulator" column of each item is what the agent checked on an emulator (Android 37 / Google Play image, Chrome 145.0.7632.218). **The Keystore of the emulator is a software implementation, so creating a passkey always fails because of S-5** (DECISIONS.md D-018). Items involving biometrics, signing, or authentication can only be checked on a device. The "Device" column is what was checked on a Pixel 10 Pro Fold (Android 17, Chrome 158.0.8127.2, debug build) on 2026-10-31.

## 0. Preparation

### 0.1 Building and installing

Debug build (applicationId `jp.nya3.fudokey.debug`, separate from the production keys):

```bash
./gradlew :app:assembleDebug
```

```bash
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The release build (applicationId `jp.nya3.fudokey`) is output unsigned. **Always sign it with the production release key** (S-11; if it is installed with another key, it cannot be updated later to an APK with the production key):

```bash
./gradlew :app:assembleRelease
```

```bash
apksigner sign --ks <release keystore> --out fudokey-release.apk app/build/outputs/apk/release/app-release-unsigned.apk
```

Before installing it, check that `Signer #1 certificate SHA-256 digest` matches the SHA-256 fingerprint of the certificate of the release key:

```bash
apksigner verify -v --print-certs fudokey-release.apk
```

### 0.2 Device setup

1. Set a screen lock (a PIN or the like), and enroll a fingerprint (a biometric that counts as BIOMETRIC_STRONG).
2. Open FudoKey and tap "Passkey provider settings". Turn on FudoKey under "Additional services" in "Passwords & passkeys".
3. Check that tapping the FudoKey item on the same screen opens the management screen of FudoKey (`settingsActivity`).

### 0.3 RPs for testing

- **webauthn.io**: Open https://webauthn.io in Chrome. When registering, setting Discoverable Credential to Required in "Advanced Settings" helps.
- **Local RP** (`tools/local-rp/`): Performs the RP-side verification (clientDataJSON, authenticatorData, the COSE key, the signature) in the page and shows the results. excludeCredentials and allowCredentials can also be specified.

  ```bash
  python3 tools/local-rp/server.py 8765
  ```

  ```bash
  adb reverse tcp:8765 tcp:8765
  ```

  Open `http://localhost:8765/` in Chrome on the device. The result of each operation appears on the `RESULT:` line of the page and in `tools/local-rp/results.jsonl` on the host. `ok` means it passed all of the RP-side verification.

## 1. §8.2 Checklist

| # | Item | Procedure | Expected result | Emulator | Device |
|---|---|---|---|---|---|
| 1 | Create → sign in → signCount increases | On the local RP, "Register (ES256, RS256)" → choose FudoKey → fingerprint. Then "Sign in (discoverable)" twice. Also Register → Authenticate on webauthn.io | The creation and each sign-in are `ok`. signCount goes 1, 2. Sign count and Last used on the management screen are updated | Checked that the creation request shows the FudoKey entry, that the key generation fails with SOFTWARE after the selection, and that Chrome gets an error (D-018). Nothing after that is checked | Verified. On the local RP, the creation and two sign-ins are `ok`, signCount 1, 2. Also succeeds on webauthn.io |
| 2 | Creating again for the same user replaces the credential | On the local RP, "Register" again with the same user name | The management screen still has one credential for that RP and user, with a newer Created. The old credential cannot sign in | Not checked (cannot create) | Verified. It is replaced and stays one credential on the management screen. Signing in with the old credential was not tried (it no longer exists) |
| 3a | excludeCredentials | After 1, "Register with excludeCredentials = stored" | No FudoKey entry is shown (excluded in the Begin phase). The RP gets InvalidStateError or NotAllowedError | Not checked | Verified. NotAllowedError |
| 3b | allowCredentials | "Sign in with allowCredentials = stored" and "… = unknown ID" | The former shows the FudoKey entry and can sign in. The latter shows no FudoKey entry | Checked that no FudoKey entry is shown when there is no credential | Verified. The former can sign in, and the latter gets NotAllowedError |
| 3c | A request without a supported algorithm | "Register with RS256 only" | No FudoKey entry is shown | Verified (only the option to use another device is shown) | Verified. NotAllowedError |
| 4 | Cancelling and failing biometric authentication | Tap "Cancel" on the prompts for creation and sign-in. Touch with a finger that is not enrolled | Cancelling gives the RP NotAllowedError. With a non-matching finger, the prompt stays open and can be retried. Failing until lockout gives the RP an error. After cancelling a creation, no credential is added on the management screen | Not checked | Verified (lockout not checked). On a device with both face and fingerprint enrolled, a non-matching finger pauses the BiometricPrompt, and even the right finger is ignored until "Try again" is tapped (system behavior) |
| 5 | Adding a fingerprint invalidates the key | After 1, add one fingerprint in the settings → open the management screen of FudoKey → try to sign in | The management screen shows the credential as "Invalidated". It does not appear in the sign-in entries. It can be deleted | Not checked | Not checked |
| 6 | Callers other than Chrome | Try 1 in browsers other than Chrome (Firefox, Samsung Internet, Chrome Beta / Dev, etc.). Also try a Credential Manager call from a native app (an app using Digital Asset Links) | No FudoKey entry is shown | Checked with an instrumented test (`CallerVerifierTest`) that a package not in the allowlist, an app with a different signature claiming to be Chrome, and a call without an origin are rejected | Not checked (no browser other than Chrome on the device) |
| 7 | Nothing is included in backups | Run `adb shell bmgr backupnow jp.nya3.fudokey`. Run the device's Google backup, and check that the app is not in the backup contents. If possible, check that there are no credentials after a transfer to a new device (device-to-device transfer) | `Backup is not allowed`. No credentials on the destination | Checked that `bmgr backupnow` returns `Backup is not allowed`, and that the flags of `dumpsys package` do not include ALLOW_BACKUP | `bmgr backupnow` gives `Backup is not allowed`, and the flags do not include ALLOW_BACKUP. The Google backup and the transfer are not checked |
| 8 | Works in airplane mode | Turn on airplane mode, and do 1 with the local RP (`adb reverse` goes over USB, so it works in airplane mode) | Creation and sign-in work | Checked that there is no `INTERNET` permission (`dumpsys package`). The behavior is not checked | Verified |
| 9 | Deletion | On the management screen, "Delete" → confirmation dialog → fingerprint | It disappears from the list. That credential cannot sign in. Cancelling the prompt does not delete it | Not checked (cannot create credentials) | Verified. Cancelling does not delete it, it is deleted after the fingerprint, and it does not appear in the sign-in entries |
| 10 | Showing StrongBox / TEE | Look at a created credential on the management screen | "Key in StrongBox" on devices with StrongBox (Pixel 3 and later, etc.), "Key in TEE" on devices without it | Not checked | Verified. "Key in StrongBox" |

### 1.1 Algorithms (D-024)

Requires Android 17 and KeyMint 5 for ML-DSA. First check that the feature version is 500 or more:

```bash
adb shell pm list features | grep hardware_keystore
```

Use the local RP. After each registration, choose FudoKey, then "Sign in (discoverable)" twice. `algorithm` in the result shows what was created. The sign-in must say `ok` without "SIGNATURE IS NOT VERIFIED"; if it says that, Chrome on the device has no ML-DSA in WebCrypto, and only webauthn.io (item 5) verifies the signature.

| # | Item | Procedure | Expected result | Device |
|---|---|---|---|---|
| 1 | ML-DSA-87 | "Register with ML-DSA-87 only" | `ML-DSA-87`, and the management screen shows "Algorithm: ML-DSA-87" and "Key in TEE" | Not checked |
| 2 | ML-DSA-65 | "Register with ML-DSA-65 only" | `ML-DSA-65`, "Key in TEE" | Not checked |
| 3 | ES384 | "Register with ES384 and ES256" | `ES384`, "Key in TEE" | Not checked |
| 4 | The strongest is chosen | "Register with all" | `ML-DSA-87`, though the page lists ES256 first | Not checked |
| 5 | A real RP | On webauthn.io, select ML-DSA-87 in "Advanced Settings", then register and authenticate. Repeat with ML-DSA-65 | Both succeed | Not checked |
| 6 | ES256 still uses StrongBox | "Register (ES256, RS256)" | `ES256`, "Key in StrongBox" | Not checked |
| 7 | Updating keeps the credentials | Install the previous version, create a passkey, then install this version over it with `adb install -r` and sign in | The passkey remains, shown as ES256, and signs in | Not checked |

If ML-DSA-87 fails where ML-DSA-65 works, put ML-DSA-65 first again (D-024).

## 2. §9 Open Questions

### 9.1 The placeholder of clientDataJSON

FudoKey returns `e30` (the base64url of `{}`) in `clientDataJSON` (D-003).

1. Create and sign in on the local RP.
2. The result is `ok`. The page decodes `clientDataJSON` and verifies `type`, `challenge`, and `origin`. `result.clientData` in the result JSON shows the real clientDataJSON that Chrome put in its place.
3. Creation and sign-in also succeed on webauthn.io.

If `clientData` is still `{}`, Chrome did not replace it. In that case, the RP's verification fails.

With Chrome 158 on a device, both the local RP and webauthn.io succeeded, confirming that Chrome replaces it with the real clientDataJSON.

### 9.2 Single tap on Android 15

Not implemented (D-019). The procedure to verify it:

1. Make an experimental build (do not commit it) that, in `PasskeyProviderService.entryFor`, passes a Signature from `KeystoreKeys.initSignature` to `setBiometricPromptData` as `BiometricPromptData(cryptoObject = CryptoObject(signature), allowedAuthenticators = BIOMETRIC_STRONG)`.
2. In `GetPasskeyActivity` after the selection, see whether `update` / `sign` on `authenticationResult.cryptoObject.signature` of `ProviderGetCredentialRequest.biometricPromptResult` succeeds.
3. Even if it succeeds, check whether the Keystore operation created in the Begin phase stays valid across processes, and whether it depends on the Service and the Activity running in the same process. **Do not work around it by making the timeout of `setUserAuthenticationParameters` greater than 0.**

### 9.3 The certificate fingerprint in the allowlist

1. Read the certificate from the APK of Chrome stable on a device:

   ```bash
   adb shell pm path com.android.chrome
   ```

   ```bash
   adb pull <path of base.apk> chrome.apk
   ```

   ```bash
   apksigner verify --print-certs chrome.apk
   ```

2. `Signer #1 certificate SHA-256 digest` matches the value in `app/src/main/assets/privileged_allowlist.json` (without the colons, in lowercase).

With Chrome 145.0.7632.218 on the emulator, it matched with `f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83`. That the FudoKey entry appeared for a request from Chrome on the emulator also shows that `getOrigin()` judged Chrome as privileged. With Chrome 158.0.8127.2 on a device, it also matched with the same value.

### 9.4 Chrome accepts BE = 0 / BS = 0

1. Create and sign in on the local RP. The page verifies that the flags are `0x45` at creation and `0x05` at authentication.
2. Creation and sign-in also succeed on webauthn.io.

With Chrome 158 on a device, both the local RP and webauthn.io succeeded.

## 3. Summary of what was checked on the emulator

- FudoKey appears as "Passkeys that never leave this device" in "Passwords & passkeys" in the device settings, and can be enabled. The button on the management screen opens the same settings screen (`createSettingsPendingIntent()`).
- The FudoKey item on the settings screen opens the management screen (`settingsActivity`; also works with the debug applicationId).
- For a creation request from Chrome, the CreateEntry of FudoKey is shown as "Stored on this device only, never synced". That is, Chrome was judged as privileged by the allowlist, and the origin was obtained (S-1).
- `CreatePasskeyActivity` with `exported="false"` is launched by a PendingIntent from Credential Manager (S-10).
- The keys on the emulator are SOFTWARE, so because of S-5 the key is deleted, the creation fails, and Chrome gets an error (D-018).
- For a request without ES256, and for an authentication request when there is no credential, no FudoKey entry is shown.
- Backup is refused. There is no `INTERNET` permission.
- Even in the release build (with R8), parsing requests works, and the app logs nothing (D-016).
- Instrumented tests: `CallerVerifierTest` (6 tests) and `CredentialDaoTest` (6 tests) all pass.

```bash
./gradlew :app:connectedDebugAndroidTest
```

## 4. What can only be checked on a device

- Binding biometrics to the CryptoObject, signing, and key generation in StrongBox / TEE (1, 2, 4, 5, 8, 9, 10 of §8.2)
- E2E with Chrome stable and a real RP (webauthn.io), §9.1 / §9.4
- The certificate of Chrome stable on a device (§9.3)
- Single tap (§9.2)

What remains after the device check on 2026-10-31: 5 and 6 of §8.2, the lockout of 4, the Google backup and the transfer of 7, and §9.2.
