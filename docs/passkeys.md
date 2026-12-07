# Passkeys and hardware keys (phase 1)

## What people get

| | Windows 10 / 11 | Android |
|---|---|---|
| Daily vault unlock without typing the master password | Windows Hello (fingerprint, face or PIN; key in the TPM when present) | Fingerprint, face or screen lock; key in the phone's secure hardware (StrongBox when present) |
| Sign in to the Clavium account with a passkey | Yes, through the browser (Windows Hello, a security key, or a phone by QR) | Yes, through Android's Credential Manager (Google Password Manager, Samsung Pass, security keys...) |
| Add or remove account passkeys | Account panel | Settings, Passkeys |

The master password is unchanged: it still unlocks the vault on its own, is needed to set up a new device, and the recovery key remains the backup.

## How it is built

- **Vault unlock** uses the vault's existing key slots. Windows Hello signs a fixed per-vault challenge (deterministic RSA), and the hashed signature opens a "Windows Hello" slot. On Android a hardware AES key, usable only after a biometric or screen-lock prompt and invalidated when fingerprints change, seals the device slot's secret. Nothing that can open the vault is stored on disk in usable form.
- **Account passkeys** are standard WebAuthn, verified on the server with Duo's py_webauthn: user verification required, discoverable credentials, single-use challenges, clone detection by counter.
  - Allowed origins: `https://<rp id>` and the Android app's signing-certificate origin, which Android accepts because `/.well-known/assetlinks.json` on the rp id names the app.
- **Desktop passkey sign-in** follows RFC 8252 (loopback redirect with PKCE): the app opens `/passkey` in the browser, the page returns a one-time code to `http://127.0.0.1:<random port>/cb`, and only the app that holds the verifier can swap it for a session.

## Before real users register passkeys

The relying-party id (`CLAVIUM_WEBAUTHN_RP_ID`, default: the host of `CLAVIUM_PUBLIC_URL`) is the domain passkeys are bound to. A passkey made for one domain never works on another, so set the final production domain first.

If the Android app is signed with another key, list its SHA-256 fingerprint in `CLAVIUM_ANDROID_CERT_SHA256`.

## Next phases

1. Strict mode: master password **and** hardware key together, required per role by the organization, with recovery-key and organization-recovery safeguards.
2. Hardware key attestation (proof the key really sits in secure hardware), then device-bound sessions.
3. Clavium as a passkey manager for other sites: Android Credential Provider, the browser extension, recent Windows 11, then Apple.
