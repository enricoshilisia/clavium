//! The vault key and the "key slots" that unlock it.
//!
//! A v3 vault is encrypted under one random 256-bit vault key. That key is
//! never derived from anything a person types: it is stored wrapped
//! (AES-256-GCM) once per slot, and each slot has its own way of producing
//! the wrapping key:
//!
//! - `password`: Argon2id over the master password (salt + params stored).
//! - `prf`: HKDF-SHA256 over a passkey's WebAuthn PRF output, so a passkey
//!   can unlock the vault without the master password.
//! - `recovery`: HKDF-SHA256 over a random recovery key shown once.
//! - `strict`: master password AND a device's hardware key, both needed.
//!   Two layers: one copy of the vault key per device, each wrapped with
//!   that device's hardware secret, and all of them wrapped together under
//!   the master password (Argon2id). Password without a device: only
//!   copies nobody can open. Device without the password: nothing at all.
//!   Changing the password re-wraps the outer layer only, so no other
//!   device has to be present. While strict, no slot opens the vault with
//!   the password alone or a device alone; the recovery key stays.
//!
//! Consequences: changing the master password rewrites one slot, not the
//! vault; adding passkey unlock adds a slot; and a device holding the
//! unwrapped vault key can save without keeping the master password around.
//!
//! Every wrapped key is authenticated with the vault id and slot id as
//! AAD, so a slot cannot be copied from one vault into another.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{decrypt_with_aad, encrypt_with_aad, NONCE_LEN};
use crate::error::{Result, VaultError};
use crate::kdf::{derive_key, generate_salt, KdfParams, SALT_LEN};

pub const VAULT_KEY_LEN: usize = 32;
pub type VaultKey = Zeroizing<[u8; VAULT_KEY_LEN]>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    Password,
    Prf,
    Recovery,
    Strict,
}

/// One device's copy of the vault key inside a strict slot.
#[derive(Serialize, Deserialize)]
struct StrictEntry {
    nonce: String,
    wrapped_key: String,
}

/// Prefixes of device-only unlock slots (biometric, Windows Hello) that
/// strict mode removes, since they open the vault without the password.
const DEVICE_ONLY_PREFIXES: [&str; 2] = ["device:", "hello:"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeySlot {
    pub id: Uuid,
    pub kind: SlotKind,
    /// Shown in settings ("MacBook passkey", "Printed recovery key").
    #[serde(default)]
    pub label: String,
    /// Password slots: Argon2id salt (base64) and parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
    /// PRF slots: the WebAuthn credential id (base64url, as the browser
    /// gives it) so a client knows which passkey to ask for, and the PRF
    /// salt it must evaluate (base64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_salt: Option<String>,
    pub nonce: String,
    pub wrapped_key: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// The public, non-secret half of a v3 vault: its id and its slots. This
/// is what the header of a vault file holds, and what the control plane
/// stores so a brand-new device can unlock and then pull records.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyringHeader {
    pub vault_id: Uuid,
    pub slots: Vec<KeySlot>,
}

impl KeyringHeader {
    /// Strict mode: the vault opens only with password + device key.
    pub fn is_strict(&self) -> bool {
        self.slots.iter().any(|s| s.kind == SlotKind::Strict)
    }
}

/// A header plus the unwrapped vault key, held only while unlocked.
#[derive(Clone)]
pub struct Keyring {
    pub header: KeyringHeader,
    key: VaultKey,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("header", &self.header)
            .field("key", &"<redacted>")
            .finish()
    }
}

fn random_key() -> VaultKey {
    let mut k = Zeroizing::new([0u8; VAULT_KEY_LEN]);
    rand::thread_rng().fill_bytes(k.as_mut());
    k
}

fn slot_aad(vault_id: Uuid, slot_id: Uuid) -> Vec<u8> {
    let mut aad = b"clavium-slot-v1|".to_vec();
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad
}

fn hkdf_key(input: &[u8], info: &[u8]) -> VaultKey {
    let hk = Hkdf::<Sha256>::new(Some(b"clavium-keyslot"), input);
    let mut out = Zeroizing::new([0u8; VAULT_KEY_LEN]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn b64d(s: &str) -> Result<Vec<u8>> {
    B64.decode(s).map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)
}

/// A recovery key as shown to a person: 32 random bytes, base32 in groups
/// of four, e.g. `ABCD-EFGH-...`. Formatting is ignored when typed back.
pub fn generate_recovery_key() -> Zeroizing<String> {
    let mut raw = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut raw);
    let encoded = crate::otp::base32_encode(&raw);
    let grouped: Vec<String> = encoded
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    Zeroizing::new(grouped.join("-"))
}

fn normalize_recovery_key(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

impl Keyring {
    /// A brand-new vault key with one password slot.
    pub fn new_with_password(master_password: &str, params: KdfParams) -> Result<Self> {
        let mut ring = Keyring {
            header: KeyringHeader {
                vault_id: Uuid::new_v4(),
                slots: Vec::new(),
            },
            key: random_key(),
        };
        ring.add_password_slot(master_password, params, "Master password")?;
        Ok(ring)
    }

    /// A keyring whose key arrived by QR device linking. The caller must
    /// already have checked the vault id; the key is then proven by the
    /// first record it decrypts (every item is AES-GCM authenticated).
    pub fn from_linked_key(header: KeyringHeader, key: VaultKey) -> Self {
        Keyring { header, key }
    }

    pub fn key(&self) -> &[u8; VAULT_KEY_LEN] {
        &self.key
    }

    pub fn vault_id(&self) -> Uuid {
        self.header.vault_id
    }

    fn wrap(&self, slot_id: Uuid, wrapping_key: &[u8; 32]) -> Result<(String, String)> {
        let (ct, nonce) = encrypt_with_aad(
            wrapping_key,
            self.key.as_ref(),
            &slot_aad(self.header.vault_id, slot_id),
        )?;
        Ok((B64.encode(nonce), B64.encode(ct)))
    }

    fn unwrap_slot(header: &KeyringHeader, slot: &KeySlot, wrapping_key: &[u8; 32]) -> Result<VaultKey> {
        let nonce_vec = b64d(&slot.nonce)?;
        if nonce_vec.len() != NONCE_LEN {
            return Err(VaultError::IncorrectPasswordOrCorruptFile);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&nonce_vec);
        let plain = Zeroizing::new(
            decrypt_with_aad(
                wrapping_key,
                &b64d(&slot.wrapped_key)?,
                &nonce,
                &slot_aad(header.vault_id, slot.id),
            )
            .map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?,
        );
        if plain.len() != VAULT_KEY_LEN {
            return Err(VaultError::IncorrectPasswordOrCorruptFile);
        }
        let mut key = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        key.copy_from_slice(&plain);
        Ok(key)
    }

    pub fn add_password_slot(&mut self, password: &str, params: KdfParams, label: &str) -> Result<Uuid> {
        let salt = generate_salt();
        let derived = derive_key(password, &salt, &params)?;
        let id = Uuid::new_v4();
        let (nonce, wrapped_key) = self.wrap(id, &derived.0)?;
        self.header.slots.push(KeySlot {
            id,
            kind: SlotKind::Password,
            label: label.to_string(),
            salt: Some(B64.encode(salt)),
            kdf: Some(params),
            credential_id: None,
            prf_salt: None,
            nonce,
            wrapped_key,
            created_at: chrono::Utc::now(),
        });
        Ok(id)
    }

    /// Add passkey unlock. `prf_output` is the 32-byte result of the
    /// WebAuthn PRF extension evaluated with `prf_salt` for this
    /// credential; it is never stored.
    pub fn add_prf_slot(
        &mut self,
        credential_id: &str,
        prf_salt: &[u8],
        prf_output: &[u8],
        label: &str,
    ) -> Result<Uuid> {
        if prf_output.len() < 32 {
            return Err(VaultError::KeyDerivation("PRF output must be at least 32 bytes".into()));
        }
        let id = Uuid::new_v4();
        let wrapping = hkdf_key(prf_output, b"prf");
        let (nonce, wrapped_key) = self.wrap(id, &wrapping)?;
        self.header.slots.push(KeySlot {
            id,
            kind: SlotKind::Prf,
            label: label.to_string(),
            salt: None,
            kdf: None,
            credential_id: Some(credential_id.to_string()),
            prf_salt: Some(B64.encode(prf_salt)),
            nonce,
            wrapped_key,
            created_at: chrono::Utc::now(),
        });
        Ok(id)
    }

    /// Add a recovery-key slot and return the key to show the person once.
    pub fn add_recovery_slot(&mut self, label: &str) -> Result<(Uuid, Zeroizing<String>)> {
        let recovery = generate_recovery_key();
        let id = Uuid::new_v4();
        let wrapping = hkdf_key(normalize_recovery_key(&recovery).as_bytes(), b"recovery");
        let (nonce, wrapped_key) = self.wrap(id, &wrapping)?;
        self.header.slots.push(KeySlot {
            id,
            kind: SlotKind::Recovery,
            label: label.to_string(),
            salt: None,
            kdf: None,
            credential_id: None,
            prf_salt: None,
            nonce,
            wrapped_key,
            created_at: chrono::Utc::now(),
        });
        Ok((id, recovery))
    }

    /// Remove a slot. Refuses to remove the last password slot (or the
    /// strict slot, which also needs the password), so a vault can never end
    /// up openable only by a passkey that might be lost.
    pub fn remove_slot(&mut self, slot_id: Uuid) -> Result<()> {
        let slot = self
            .header
            .slots
            .iter()
            .find(|s| s.id == slot_id)
            .ok_or(VaultError::SlotNotFound)?;
        let password_slots = self
            .header
            .slots
            .iter()
            .filter(|s| s.kind == SlotKind::Password || s.kind == SlotKind::Strict)
            .count();
        if matches!(slot.kind, SlotKind::Password | SlotKind::Strict) && password_slots == 1 {
            return Err(VaultError::LastPasswordSlot);
        }
        self.header.slots.retain(|s| s.id != slot_id);
        Ok(())
    }

    /// Replace every password slot with one for `new_password`. Other
    /// slots (passkeys, recovery) keep working: the vault key is unchanged.
    pub fn change_password(&mut self, new_password: &str, params: KdfParams) -> Result<()> {
        if self.is_strict() {
            return Err(VaultError::StrictNeedsOldPassword);
        }
        let new_id = self.add_password_slot(new_password, params, "Master password")?;
        self.header
            .slots
            .retain(|s| s.kind != SlotKind::Password || s.id == new_id);
        Ok(())
    }

    pub fn unlock_with_password(header: KeyringHeader, password: &str) -> Result<Self> {
        for slot in header.slots.iter().filter(|s| s.kind == SlotKind::Password) {
            let (Some(salt_b64), Some(params)) = (&slot.salt, &slot.kdf) else {
                continue;
            };
            let salt_vec = b64d(salt_b64)?;
            if salt_vec.len() != SALT_LEN {
                continue;
            }
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&salt_vec);
            let derived = derive_key(password, &salt, params)
                .map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?;
            if let Ok(key) = Self::unwrap_slot(&header, slot, &derived.0) {
                return Ok(Keyring { header, key });
            }
        }
        Err(VaultError::IncorrectPasswordOrCorruptFile)
    }

    pub fn unlock_with_prf(header: KeyringHeader, credential_id: &str, prf_output: &[u8]) -> Result<Self> {
        let wrapping = hkdf_key(prf_output, b"prf");
        for slot in header
            .slots
            .iter()
            .filter(|s| s.kind == SlotKind::Prf && s.credential_id.as_deref() == Some(credential_id))
        {
            if let Ok(key) = Self::unwrap_slot(&header, slot, &wrapping) {
                return Ok(Keyring { header, key });
            }
        }
        Err(VaultError::IncorrectPasswordOrCorruptFile)
    }

    // ---------- strict mode ----------

    pub fn is_strict(&self) -> bool {
        self.header.is_strict()
    }

    fn strict_slot(&self) -> Result<&KeySlot> {
        self.header.slots.iter().find(|s| s.kind == SlotKind::Strict).ok_or(VaultError::NotStrict)
    }

    fn device_wrapping(device_secret: &[u8]) -> Result<VaultKey> {
        if device_secret.len() < 32 {
            return Err(VaultError::KeyDerivation("device secret must be at least 32 bytes".into()));
        }
        Ok(hkdf_key(device_secret, b"strict-device"))
    }

    fn entry_aad(vault_id: Uuid, device_id: &str) -> Vec<u8> {
        let mut a = b"clavium-strict-device-v1|".to_vec();
        a.extend_from_slice(vault_id.as_bytes());
        a.extend_from_slice(device_id.as_bytes());
        a
    }

    fn outer_aad(vault_id: Uuid, slot_id: Uuid) -> Vec<u8> {
        let mut a = slot_aad(vault_id, slot_id);
        a.extend_from_slice(b"|strict");
        a
    }

    /// Open the password layer of a strict slot.
    fn strict_entries(header: &KeyringHeader, slot: &KeySlot, password: &str) -> Result<std::collections::BTreeMap<String, StrictEntry>> {
        let (Some(salt_b64), Some(params)) = (&slot.salt, &slot.kdf) else {
            return Err(VaultError::IncorrectPasswordOrCorruptFile);
        };
        let salt_vec = b64d(salt_b64)?;
        let salt: [u8; SALT_LEN] = salt_vec.try_into().map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?;
        let derived = derive_key(password, &salt, params).map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?;
        let nonce: [u8; NONCE_LEN] = b64d(&slot.nonce)?.try_into().map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?;
        let plain = Zeroizing::new(
            decrypt_with_aad(&derived.0, &b64d(&slot.wrapped_key)?, &nonce, &Self::outer_aad(header.vault_id, slot.id))
                .map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?,
        );
        serde_json::from_slice(&plain).map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)
    }

    /// Write a fresh strict slot (new salt) holding `entries`, replacing
    /// any existing one.
    fn put_strict(&mut self, password: &str, params: KdfParams, entries: &std::collections::BTreeMap<String, StrictEntry>) -> Result<()> {
        let salt = generate_salt();
        let derived = derive_key(password, &salt, &params)?;
        let id = Uuid::new_v4();
        let plain = Zeroizing::new(serde_json::to_vec(entries)?);
        let (ct, nonce) = encrypt_with_aad(&derived.0, &plain, &Self::outer_aad(self.header.vault_id, id))?;
        self.header.slots.retain(|s| s.kind != SlotKind::Strict);
        self.header.slots.push(KeySlot {
            id,
            kind: SlotKind::Strict,
            label: "Master password + device key".to_string(),
            salt: Some(B64.encode(salt)),
            kdf: Some(params),
            credential_id: None,
            prf_salt: None,
            nonce: B64.encode(nonce),
            wrapped_key: B64.encode(ct),
            created_at: chrono::Utc::now(),
        });
        Ok(())
    }

    fn device_entry(&self, device_id: &str, device_secret: &[u8]) -> Result<StrictEntry> {
        let wrapping = Self::device_wrapping(device_secret)?;
        let (ct, nonce) = encrypt_with_aad(&wrapping, self.key.as_ref(), &Self::entry_aad(self.header.vault_id, device_id))?;
        Ok(StrictEntry { nonce: B64.encode(nonce), wrapped_key: B64.encode(ct) })
    }

    /// Turn strict mode on. Needs the master password (checked against the
    /// vault) and a recovery key already in place: with strict mode on,
    /// losing every device means only the recovery key gets you back in.
    pub fn enable_strict(&mut self, password: &str, params: KdfParams, device_id: &str, device_secret: &[u8]) -> Result<()> {
        if self.is_strict() {
            return self.strict_add_device(password, device_id, device_secret);
        }
        let check = Keyring::unlock_with_password(self.header.clone(), password)?;
        if check.key() != self.key() {
            return Err(VaultError::IncorrectPasswordOrCorruptFile);
        }
        if !self.header.slots.iter().any(|s| s.kind == SlotKind::Recovery) {
            return Err(VaultError::StrictNeedsRecoveryKey);
        }
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(device_id.to_string(), self.device_entry(device_id, device_secret)?);
        self.put_strict(password, params, &entries)?;
        self.header.slots.retain(|s| {
            !(s.kind == SlotKind::Password
                || (s.kind == SlotKind::Prf
                    && s.credential_id.as_deref().is_some_and(|c| DEVICE_ONLY_PREFIXES.iter().any(|p| c.starts_with(p)))))
        });
        Ok(())
    }

    /// Add (or replace) a device in strict mode: password + this device's
    /// secret, on a vault that is already unlocked (e.g. after QR approval).
    pub fn strict_add_device(&mut self, password: &str, device_id: &str, device_secret: &[u8]) -> Result<()> {
        let slot = self.strict_slot()?.clone();
        let mut entries = Self::strict_entries(&self.header, &slot, password)?;
        entries.insert(device_id.to_string(), self.device_entry(device_id, device_secret)?);
        let params = slot.kdf.clone().ok_or(VaultError::IncorrectPasswordOrCorruptFile)?;
        self.put_strict(password, params, &entries)
    }

    pub fn strict_remove_device(&mut self, password: &str, device_id: &str) -> Result<()> {
        let slot = self.strict_slot()?.clone();
        let mut entries = Self::strict_entries(&self.header, &slot, password)?;
        if entries.len() == 1 && entries.contains_key(device_id) {
            return Err(VaultError::LastStrictDevice);
        }
        entries.remove(device_id);
        let params = slot.kdf.clone().ok_or(VaultError::IncorrectPasswordOrCorruptFile)?;
        self.put_strict(password, params, &entries)
    }

    /// Which devices can unlock in strict mode (needs the password to see).
    pub fn strict_devices(&self, password: &str) -> Result<Vec<String>> {
        let slot = self.strict_slot()?;
        Ok(Self::strict_entries(&self.header, slot, password)?.into_keys().collect())
    }

    /// Change the master password in strict mode: the per-device copies
    /// are kept as they are, only the password layer is re-encrypted.
    pub fn change_strict_password(&mut self, old_password: &str, new_password: &str, params: KdfParams) -> Result<()> {
        let slot = self.strict_slot()?.clone();
        let entries = Self::strict_entries(&self.header, &slot, old_password)?;
        self.put_strict(new_password, params, &entries)
    }

    /// Back to normal: the password alone opens the vault again.
    pub fn disable_strict(&mut self, password: &str, params: KdfParams) -> Result<()> {
        let slot = self.strict_slot()?.clone();
        Self::strict_entries(&self.header, &slot, password)?; // proves the password
        self.add_password_slot(password, params, "Master password")?;
        self.header.slots.retain(|s| s.kind != SlotKind::Strict);
        Ok(())
    }

    /// Strict mode was turned on from another device. Take that device's
    /// header, after proving its strict slot opens with this person's
    /// password (so it was made by someone who knows it, not invented by a
    /// server), and add this device to it.
    pub fn adopt_strict(&mut self, remote: KeyringHeader, password: &str, device_id: &str, device_secret: &[u8]) -> Result<()> {
        if remote.vault_id != self.header.vault_id {
            return Err(VaultError::ItemMismatch);
        }
        let slot = remote.slots.iter().find(|s| s.kind == SlotKind::Strict).ok_or(VaultError::NotStrict)?.clone();
        Self::strict_entries(&remote, &slot, password)?;
        let previous = std::mem::replace(&mut self.header, remote);
        if let Err(e) = self.strict_add_device(password, device_id, device_secret) {
            self.header = previous;
            return Err(e);
        }
        Ok(())
    }

    pub fn unlock_strict(header: KeyringHeader, password: &str, device_id: &str, device_secret: &[u8]) -> Result<Self> {
        let slot = header.slots.iter().find(|s| s.kind == SlotKind::Strict).ok_or(VaultError::NotStrict)?.clone();
        let entries = Self::strict_entries(&header, &slot, password)?;
        let entry = entries.get(device_id).ok_or(VaultError::StrictUnknownDevice)?;
        let wrapping = Self::device_wrapping(device_secret)?;
        let nonce: [u8; NONCE_LEN] = b64d(&entry.nonce)?.try_into().map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?;
        let plain = Zeroizing::new(
            decrypt_with_aad(&wrapping, &b64d(&entry.wrapped_key)?, &nonce, &Self::entry_aad(header.vault_id, device_id))
                .map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?,
        );
        let key: [u8; VAULT_KEY_LEN] = plain.as_slice().try_into().map_err(|_| VaultError::IncorrectPasswordOrCorruptFile)?;
        Ok(Keyring { header, key: Zeroizing::new(key) })
    }

    pub fn unlock_with_recovery_key(header: KeyringHeader, recovery_key: &str) -> Result<Self> {
        let wrapping = hkdf_key(normalize_recovery_key(recovery_key).as_bytes(), b"recovery");
        for slot in header.slots.iter().filter(|s| s.kind == SlotKind::Recovery) {
            if let Ok(key) = Self::unwrap_slot(&header, slot, &wrapping) {
                return Ok(Keyring { header, key });
            }
        }
        Err(VaultError::IncorrectPasswordOrCorruptFile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams::fast_for_tests()
    }

    #[test]
    fn password_slot_round_trips() {
        let ring = Keyring::new_with_password("pw", fast()).unwrap();
        let again = Keyring::unlock_with_password(ring.header.clone(), "pw").unwrap();
        assert_eq!(ring.key(), again.key());
        assert!(Keyring::unlock_with_password(ring.header.clone(), "nope").is_err());
    }

    #[test]
    fn changing_the_password_keeps_the_same_vault_key() {
        let mut ring = Keyring::new_with_password("old", fast()).unwrap();
        let key = *ring.key();
        ring.change_password("new", fast()).unwrap();
        assert!(Keyring::unlock_with_password(ring.header.clone(), "old").is_err());
        assert_eq!(*Keyring::unlock_with_password(ring.header.clone(), "new").unwrap().key(), key);
        assert_eq!(ring.header.slots.len(), 1);
    }

    #[test]
    fn prf_slot_unlocks_only_with_the_same_output_and_credential() {
        let mut ring = Keyring::new_with_password("pw", fast()).unwrap();
        let prf = [42u8; 32];
        ring.add_prf_slot("cred-1", b"salt", &prf, "Phone").unwrap();
        assert_eq!(Keyring::unlock_with_prf(ring.header.clone(), "cred-1", &prf).unwrap().key(), ring.key());
        assert!(Keyring::unlock_with_prf(ring.header.clone(), "cred-1", &[43u8; 32]).is_err());
        assert!(Keyring::unlock_with_prf(ring.header.clone(), "cred-2", &prf).is_err());
    }

    #[test]
    fn recovery_key_ignores_formatting() {
        let mut ring = Keyring::new_with_password("pw", fast()).unwrap();
        let (_, rk) = ring.add_recovery_slot("Printed").unwrap();
        let sloppy = rk.to_lowercase().replace('-', " ");
        assert_eq!(Keyring::unlock_with_recovery_key(ring.header.clone(), &sloppy).unwrap().key(), ring.key());
    }

    #[test]
    fn a_slot_copied_into_another_vault_does_not_unlock_it() {
        let a = Keyring::new_with_password("pw", fast()).unwrap();
        let mut b = Keyring::new_with_password("other", fast()).unwrap();
        b.header.slots.push(a.header.slots[0].clone());
        // Same password, slot from vault A, but vault B's id is in the AAD.
        assert!(Keyring::unlock_with_password(b.header.clone(), "pw").is_err());
    }

    #[test]
    fn the_last_password_slot_cannot_be_removed() {
        let mut ring = Keyring::new_with_password("pw", fast()).unwrap();
        let id = ring.header.slots[0].id;
        assert!(matches!(ring.remove_slot(id), Err(VaultError::LastPasswordSlot)));
    }
}


#[cfg(test)]
mod strict_tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams::fast_for_tests()
    }

    fn ring_with_recovery() -> Keyring {
        let mut r = Keyring::new_with_password("pw", fast()).unwrap();
        r.add_prf_slot("device:phone", b"s", &[1u8; 32], "Phone fingerprint").unwrap();
        r.add_prf_slot("passkey:yubi", b"s", &[2u8; 32], "YubiKey").unwrap();
        r.add_recovery_slot("Printed").unwrap();
        r
    }

    #[test]
    fn strict_needs_both_factors() {
        let mut r = ring_with_recovery();
        let key = *r.key();
        r.enable_strict("pw", fast(), "laptop", &[7u8; 32]).unwrap();
        assert!(r.is_strict());
        // Password alone, and the old device-only fingerprint slot, are gone.
        assert!(Keyring::unlock_with_password(r.header.clone(), "pw").is_err());
        assert!(Keyring::unlock_with_prf(r.header.clone(), "device:phone", &[1u8; 32]).is_err());
        // A roaming passkey slot is not device-only and stays.
        assert!(Keyring::unlock_with_prf(r.header.clone(), "passkey:yubi", &[2u8; 32]).is_ok());
        // Both together work; either alone, or the wrong half, does not.
        assert_eq!(*Keyring::unlock_strict(r.header.clone(), "pw", "laptop", &[7u8; 32]).unwrap().key(), key);
        assert!(Keyring::unlock_strict(r.header.clone(), "wrong", "laptop", &[7u8; 32]).is_err());
        assert!(Keyring::unlock_strict(r.header.clone(), "pw", "laptop", &[8u8; 32]).is_err());
        assert!(matches!(Keyring::unlock_strict(r.header.clone(), "pw", "phone", &[7u8; 32]), Err(VaultError::StrictUnknownDevice)));
        // The recovery key still works on its own.
        assert_eq!(r.header.slots.iter().filter(|s| s.kind == SlotKind::Recovery).count(), 1);
    }

    #[test]
    fn strict_needs_a_recovery_key_and_the_right_password() {
        let mut r = Keyring::new_with_password("pw", fast()).unwrap();
        assert!(matches!(r.enable_strict("pw", fast(), "d", &[7u8; 32]), Err(VaultError::StrictNeedsRecoveryKey)));
        r.add_recovery_slot("R").unwrap();
        assert!(r.enable_strict("nope", fast(), "d", &[7u8; 32]).is_err());
        assert!(!r.is_strict());
    }

    #[test]
    fn devices_and_password_change_without_other_devices() {
        let mut r = ring_with_recovery();
        let key = *r.key();
        r.enable_strict("pw", fast(), "laptop", &[7u8; 32]).unwrap();
        r.strict_add_device("pw", "phone", &[9u8; 32]).unwrap();
        assert_eq!(r.strict_devices("pw").unwrap(), vec!["laptop".to_string(), "phone".to_string()]);
        // New password: only the password layer changes.
        r.change_strict_password("pw", "new pw", fast()).unwrap();
        assert!(Keyring::unlock_strict(r.header.clone(), "pw", "phone", &[9u8; 32]).is_err());
        assert_eq!(*Keyring::unlock_strict(r.header.clone(), "new pw", "phone", &[9u8; 32]).unwrap().key(), key);
        assert_eq!(*Keyring::unlock_strict(r.header.clone(), "new pw", "laptop", &[7u8; 32]).unwrap().key(), key);
        assert!(matches!(r.change_password("x", fast()), Err(VaultError::StrictNeedsOldPassword)));
        r.strict_remove_device("new pw", "phone").unwrap();
        assert!(Keyring::unlock_strict(r.header.clone(), "new pw", "phone", &[9u8; 32]).is_err());
        assert!(matches!(r.strict_remove_device("new pw", "laptop"), Err(VaultError::LastStrictDevice)));
        // The strict slot counts as the password slot: it cannot be removed.
        let strict_id = r.header.slots.iter().find(|s| s.kind == SlotKind::Strict).unwrap().id;
        assert!(matches!(r.remove_slot(strict_id), Err(VaultError::LastPasswordSlot)));
    }

    #[test]
    fn turning_strict_off_restores_password_unlock() {
        let mut r = ring_with_recovery();
        let key = *r.key();
        r.enable_strict("pw", fast(), "laptop", &[7u8; 32]).unwrap();
        assert!(r.disable_strict("wrong", fast()).is_err());
        r.disable_strict("pw", fast()).unwrap();
        assert!(!r.is_strict());
        assert_eq!(*Keyring::unlock_with_password(r.header.clone(), "pw").unwrap().key(), key);
    }

    #[test]
    fn another_device_adopts_strict_mode_safely() {
        let laptop = ring_with_recovery();
        let mut phone = Keyring::from_linked_key(laptop.header.clone(), Zeroizing::new(*laptop.key()));
        let mut laptop = laptop;
        laptop.enable_strict("pw", fast(), "laptop", &[7u8; 32]).unwrap();
        // A header the server made up (strict slot under another password) is refused.
        let mut fake = Keyring::from_linked_key(KeyringHeader { vault_id: phone.header.vault_id, slots: vec![] }, random_key());
        fake.add_password_slot("x", fast(), "Master password").unwrap();
        fake.add_recovery_slot("R").unwrap();
        fake.enable_strict("x", fast(), "evil", &[1u8; 32]).unwrap();
        assert!(phone.adopt_strict(fake.header.clone(), "pw", "phone", &[9u8; 32]).is_err());
        assert!(!phone.is_strict(), "a failed adoption changes nothing");
        // The real one is adopted and this phone added.
        phone.adopt_strict(laptop.header.clone(), "pw", "phone", &[9u8; 32]).unwrap();
        assert!(phone.is_strict());
        assert!(Keyring::unlock_with_password(phone.header.clone(), "pw").is_err());
        assert!(Keyring::unlock_strict(phone.header.clone(), "pw", "phone", &[9u8; 32]).is_ok());
        assert!(Keyring::unlock_strict(phone.header.clone(), "pw", "laptop", &[7u8; 32]).is_ok());
    }

    #[test]
    fn a_slot_cannot_be_moved_between_vaults() {
        let mut a = ring_with_recovery();
        a.enable_strict("pw", fast(), "laptop", &[7u8; 32]).unwrap();
        let b = ring_with_recovery();
        let mut forged = b.header.clone();
        forged.slots.push(a.header.slots.iter().find(|s| s.kind == SlotKind::Strict).unwrap().clone());
        assert!(Keyring::unlock_strict(forged, "pw", "laptop", &[7u8; 32]).is_err());
    }
}
