# FudoKey

FudoKey is a passkey provider for Android that keeps every passkey bound to the
hardware of a single device. Private keys are generated in the Android Keystore
(StrongBox when available, otherwise the TEE), are usable only after a strong
biometric authentication, and never leave the device: there is no sync, backup,
or export.

It plugs into the Credential Manager of Android 14 and later as a credential
provider, so Chrome for Android can create and use passkeys with it like with
any other passkey provider.

The name comes from the Japanese word *fudō*, "immovable": a key that
never moves off the device. It is also a play on FIDO.

## Should you use it?

Probably not. For most people, a synced passkey provider such as Google
Password Manager is the better choice: passkeys follow you to a new device, and
losing a phone does not lock you out of your accounts.

FudoKey is for the narrow case where you deliberately want a passkey that
cannot be copied off a device, and you accept what comes with it:

- **Losing, resetting, or replacing the device loses every passkey on it.**
  Keep another way to sign in to each account, such as a second passkey or a
  hardware security key.
- Enrolling a new fingerprint invalidates the existing passkeys, by design of
  the Keystore keys.
- Uninstalling the app also loses every passkey. Android accepts an update
  only when it is signed with the same key, so switching to another signing
  key means uninstalling first.

If that is what you are looking for, this repository may serve as a reference
for building such a provider.

## Features

- Creates and uses discoverable WebAuthn credentials, with attestation `none`:
  ES384 when the site accepts it, otherwise ES256. ES256 keys are in StrongBox
  when the device has it; ES384 keys are always in the TEE, since StrongBox
  supports only P-256
- Requires a strong biometric for every creation and sign-in; no fallback to
  the PIN or the device credential
- Accepts requests only from Chrome stable, verified against a bundled
  allowlist of its signing certificate
- No `INTERNET` permission, and excluded from all backups
- A management screen that lists the passkeys, with their security level and
  algorithm, and deletes them

Not supported: passwords, browsers other than Chrome, native apps, hybrid
sign-in to other devices with a QR code, and any form of sync, backup, export,
or import. See [docs/DESIGN.md](docs/DESIGN.md) for the full requirements.

## No Play Store release

There is no plan to publish FudoKey on Google Play or in any other store. A
store release would come with responsibilities to its users — support,
updates, and the consequences of passkeys lost with a device — that this
project cannot take on. The source is published as is, for those who want to
build it for themselves.

## Using it yourself

If you intend to rely on FudoKey for real accounts:

1. **Review its security yourself first**, for example by asking a coding agent
   to do a security review of the whole repository. Do not take the design
   documents' word for it.
2. **Prepare a release signing key you manage properly.** Keystore keys are
   tied to the app's signature: whoever holds the key can ship an update that
   uses your passkeys, and losing the key means you can never update the app
   without losing them. Keep it offline or in hardware, and never in the
   repository.
3. **Sideload it with `adb install`.**

If you want your own applicationId instead of `jp.nya3.fudokey`, change it in
[app/build.gradle.kts](app/build.gradle.kts) before the first install. Like the
signing key, it cannot be changed later without losing the passkeys.

Building requires the Android SDK and JDK 17 or later. The release build is
output unsigned on purpose, so that it is always signed with your own key:

```bash
./gradlew :app:assembleRelease
```

```bash
apksigner sign --ks <your release keystore> --out fudokey-release.apk app/build/outputs/apk/release/app-release-unsigned.apk
```

Before installing, check that the signer is your release key:

```bash
apksigner verify --print-certs fudokey-release.apk
```

```bash
adb install fudokey-release.apk
```

Then turn on FudoKey under "Passwords & passkeys" → "Additional services" in
the device settings. Debug builds use the applicationId with a `.debug`
suffix, so they never mix with the passkeys of the release build.

The device needs Android 14 or later, a screen lock, and an enrolled strong
biometric such as a fingerprint. Creation fails on devices, including
emulators, whose Keystore is not backed by secure hardware.

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md): the requirements and the design, including
  the security requirements S-1 to S-11. It was written as the specification
  for the coding agent that implemented the app, so §10 is addressed to it.
- [docs/DECISIONS.md](docs/DECISIONS.md): the decisions made during the
  implementation.
- [docs/MANUAL_TEST.md](docs/MANUAL_TEST.md): the manual test procedures and
  their results on an emulator and a device.

## License

[Apache License 2.0](LICENSE)
