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

## Strict mode

The vault opens only with the master password **and** a device's hardware key (Windows Hello, or the phone's security chip behind its fingerprint or screen lock).

- **How it works:** one copy of the vault key per device, each wrapped with that device's hardware secret, all wrapped together under the master password. A password alone, or a device alone, opens nothing.
- **Changing the password** re-encrypts only the outer layer, so other devices need not be present.
- **Turning it on** needs the master password and an existing recovery key. It removes the password-only and device-only unlock methods; the recovery key stays as the way back if every device is lost.
- **Other devices** are told on their next sync and join under Security / Settings with the master password plus their own hardware key. A strict setup from the server is accepted only if it opens with the person's password, so a server cannot invent one.
- **Organizations** can require it in the console policy. The server checks each member's synced key list (it never sees keys) and keeps the organization's team vaults closed until the member's vault is strict. The console shows each member's unlock method.

## Next phases

1. Organization recovery (a threshold of admins can restore access), and per-role strict requirements.
2. Hardware key attestation (proof the key really sits in secure hardware), then device-bound sessions.
3. Clavium as a passkey manager for other sites: Android Credential Provider, the browser extension, recent Windows 11, then Apple.
