//! Windows Hello vault unlock (Windows 10 and 11).
//!
//! Windows Hello keeps a key pair for Clavium (in the TPM chip when the
//! PC has one) that only signs after a fingerprint, face or PIN check.
//! Clavium asks it to sign a fixed per-vault challenge; RSA PKCS#1 v1.5
//! signatures are deterministic, so the same check always yields the same
//! signature, which (hashed) opens the vault's Windows Hello key slot. The
//! signature never leaves this PC and nothing usable is stored on disk.
//! KeePassXC uses the same construction.

use std::fs;
use std::path::PathBuf;

use clavium_security_core::{Record, Vault};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::State;

use crate::state::{AppState, VaultSession};

fn credential_id(vault_id: &str) -> String {
    format!("hello:{vault_id}")
}

fn challenge(vault_id: &str) -> Vec<u8> {
    format!("clavium-hello-v1|{vault_id}").into_bytes()
}

fn secret_from_signature(sig: &[u8]) -> [u8; 32] {
    Sha256::digest([b"clavium-hello-secret|".as_slice(), sig].concat()).into()
}

#[cfg(windows)]
mod native {
    use windows::core::{Array, HSTRING};
    use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;

    fn name(vault_id: &str) -> HSTRING {
        HSTRING::from(format!("Clavium-{vault_id}"))
    }

    fn status_err(s: KeyCredentialStatus) -> String {
        match s {
            KeyCredentialStatus::UserCanceled => "cancelled".into(),
            KeyCredentialStatus::NotFound => "Windows Hello has no Clavium key for this vault. Turn Windows Hello unlock on again.".into(),
            KeyCredentialStatus::SecurityDeviceLocked => "Windows Hello is locked after too many attempts. Use your master password.".into(),
            KeyCredentialStatus::UserPrefersPassword => "cancelled".into(),
            _ => "Windows Hello could not be used. Use your master password.".into(),
        }
    }

    pub fn available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
    }

    pub fn create(vault_id: &str) -> Result<(), String> {
        let r = KeyCredentialManager::RequestCreateAsync(&name(vault_id), KeyCredentialCreationOption::ReplaceExisting)
            .and_then(|op| op.join())
            .map_err(|e| e.message().to_string())?;
        let status = r.Status().map_err(|e| e.message().to_string())?;
        if status != KeyCredentialStatus::Success {
            return Err(status_err(status));
        }
        Ok(())
    }

    pub fn sign(vault_id: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let opened = KeyCredentialManager::OpenAsync(&name(vault_id)).and_then(|op| op.join()).map_err(|e| e.message().to_string())?;
        let status = opened.Status().map_err(|e| e.message().to_string())?;
        if status != KeyCredentialStatus::Success {
            return Err(status_err(status));
        }
        let cred = opened.Credential().map_err(|e| e.message().to_string())?;
        let buf = CryptographicBuffer::CreateFromByteArray(data).map_err(|e| e.message().to_string())?;
        let signed = cred.RequestSignAsync(&buf).and_then(|op| op.join()).map_err(|e| e.message().to_string())?;
        let status = signed.Status().map_err(|e| e.message().to_string())?;
        if status != KeyCredentialStatus::Success {
            return Err(status_err(status));
        }
        let out = signed.Result().map_err(|e| e.message().to_string())?;
        let mut bytes = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&out, &mut bytes).map_err(|e| e.message().to_string())?;
        Ok(bytes.to_vec())
    }

    pub fn delete(vault_id: &str) {
        let _ = KeyCredentialManager::DeleteAsync(&name(vault_id)).and_then(|op| op.join());
    }
}

#[cfg(not(windows))]
mod native {
    pub fn available() -> bool {
        false
    }
    pub fn create(_: &str) -> Result<(), String> {
        Err("Windows Hello is only available on Windows.".into())
    }
    pub fn sign(_: &str, _: &[u8]) -> Result<Vec<u8>, String> {
        Err("Windows Hello is only available on Windows.".into())
    }
    pub fn delete(_: &str) {}
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloStatus {
    pub available: bool,
    pub enabled: bool,
}

fn vault_id_of(session: &VaultSession) -> Result<String, String> {
    Ok(session.vault.keyring().ok_or("this vault has no key slots")?.vault_id().to_string())
}

/// Is Windows Hello set up on this PC, and does this vault have a Hello slot?
#[tauri::command]
pub fn hello_status(state: State<AppState>, path: Option<String>) -> HelloStatus {
    let available = native::available();
    let enabled = (|| -> Option<bool> {
        let header = match state.session.lock().ok()?.as_ref() {
            Some(s) => s.vault.keyring()?.header.clone(),
            None => Vault::read_header(&fs::read(PathBuf::from(path?)).ok()?).ok()?,
        };
        let id = credential_id(&header.vault_id.to_string());
        Some(header.slots.iter().any(|s| s.credential_id.as_deref() == Some(id.as_str())))
    })()
    .unwrap_or(false);
    HelloStatus { available, enabled }
}

/// Turn on Windows Hello unlock for the open vault (asks for Hello twice:
/// once to create the key, once to sign).
#[tauri::command]
pub fn hello_enable(state: State<AppState>) -> Result<(), String> {
    let vault_id = {
        let guard = state.session.lock().map_err(|_| "busy")?;
        vault_id_of(guard.as_ref().ok_or("no vault is unlocked")?)?
    };
    // No lock is held while Windows shows its prompt.
    native::create(&vault_id)?;
    let sig = native::sign(&vault_id, &challenge(&vault_id))?;
    let secret = secret_from_signature(&sig);
    let mut guard = state.session.lock().map_err(|_| "busy")?;
    let session = guard.as_mut().ok_or("no vault is unlocked")?;
    let cred = credential_id(&vault_id);
    let old: Vec<_> = session
        .vault
        .keyring()
        .map(|k| k.header.slots.iter().filter(|s| s.credential_id.as_deref() == Some(cred.as_str())).map(|s| s.id).collect())
        .unwrap_or_default();
    for id in old {
        let _ = session.vault.remove_slot(id);
    }
    session
        .vault
        .add_prf_slot(&cred, b"windows-hello", &secret, "Windows Hello")
        .map_err(|e| e.to_string())?;
    crate::commands::reseal_session(session)
}

#[tauri::command]
pub fn hello_disable(state: State<AppState>) -> Result<(), String> {
    let mut guard = state.session.lock().map_err(|_| "busy")?;
    let session = guard.as_mut().ok_or("no vault is unlocked")?;
    let vault_id = vault_id_of(session)?;
    let cred = credential_id(&vault_id);
    let ids: Vec<_> = session
        .vault
        .keyring()
        .map(|k| k.header.slots.iter().filter(|s| s.credential_id.as_deref() == Some(cred.as_str())).map(|s| s.id).collect())
        .unwrap_or_default();
    for id in ids {
        session.vault.remove_slot(id).map_err(|e| e.to_string())?;
    }
    crate::commands::reseal_session(session)?;
    native::delete(&vault_id);
    Ok(())
}

/// Unlock the vault at `path` with Windows Hello.
#[tauri::command]
pub fn vault_unlock_hello(state: State<AppState>, path: String) -> Result<Vec<Record>, String> {
    let path = PathBuf::from(path);
    let bytes = fs::read(&path).map_err(|e| format!("could not read vault file: {e}"))?;
    let header = Vault::read_header(&bytes).map_err(|e| e.to_string())?;
    let vault_id = header.vault_id.to_string();
    let sig = native::sign(&vault_id, &challenge(&vault_id))?;
    let secret = secret_from_signature(&sig);
    let vault = Vault::open_with_prf(&bytes, &credential_id(&vault_id), &secret)
        .map_err(|_| "Windows Hello no longer matches this vault. Unlock with your master password, then turn Windows Hello on again.".to_string())?;
    let records = vault.list_records();
    let mut guard = state.session.lock().map_err(|_| "busy")?;
    *guard = Some(VaultSession { vault, path });
    drop(guard);
    if let Ok(mut teams) = state.teams.lock() {
        teams.lock();
    }
    Ok(records)
}

// ---------- strict mode: master password AND Windows Hello ----------

fn strict_device_id(vault_id: &str) -> String {
    format!("windows-hello:{vault_id}")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StrictStatus {
    pub strict: bool,
    pub hello_available: bool,
}

/// Is the vault (open, or the file at `path`) in strict mode?
#[tauri::command]
pub fn strict_status(state: State<AppState>, path: Option<String>) -> StrictStatus {
    let strict = (|| -> Option<bool> {
        match state.session.lock().ok()?.as_ref() {
            Some(s) => Some(s.vault.is_strict()),
            None => Some(Vault::read_header(&fs::read(PathBuf::from(path?)).ok()?).ok()?.is_strict()),
        }
    })()
    .unwrap_or(false);
    StrictStatus { strict, hello_available: native::available() }
}

/// Turn on strict mode for the open vault with Windows Hello as this PC's
/// key. Needs the master password and an existing recovery key.
#[tauri::command]
pub fn strict_enable(state: State<AppState>, master_password: String) -> Result<(), String> {
    let vault_id = {
        let guard = state.session.lock().map_err(|_| "busy")?;
        vault_id_of(guard.as_ref().ok_or("no vault is unlocked")?)?
    };
    // Make sure this PC has its Windows Hello key, then get its secret.
    if native::sign(&vault_id, &challenge(&vault_id)).is_err() {
        native::create(&vault_id)?;
    }
    let secret = secret_from_signature(&native::sign(&vault_id, &challenge(&vault_id))?);
    let mut guard = state.session.lock().map_err(|_| "busy")?;
    let session = guard.as_mut().ok_or("no vault is unlocked")?;
    session
        .vault
        .enable_strict(&master_password, clavium_security_core::KdfParams::default(), &strict_device_id(&vault_id), &secret)
        .map_err(|e| e.to_string())?;
    crate::commands::reseal_session(session)
}

/// Strict mode was turned on from another device: join it (the header is
/// accepted only if its strict slot opens with this password).
#[tauri::command]
pub fn strict_adopt(state: State<AppState>, header: String, master_password: String) -> Result<(), String> {
    let remote: clavium_security_core::KeyringHeader = serde_json::from_str(&header).map_err(|e| format!("bad keyring from server: {e}"))?;
    let vault_id = {
        let guard = state.session.lock().map_err(|_| "busy")?;
        vault_id_of(guard.as_ref().ok_or("no vault is unlocked")?)?
    };
    if native::sign(&vault_id, &challenge(&vault_id)).is_err() {
        native::create(&vault_id)?;
    }
    let secret = secret_from_signature(&native::sign(&vault_id, &challenge(&vault_id))?);
    let mut guard = state.session.lock().map_err(|_| "busy")?;
    let session = guard.as_mut().ok_or("no vault is unlocked")?;
    session
        .vault
        .adopt_strict(remote, &master_password, &strict_device_id(&vault_id), &secret)
        .map_err(|e| e.to_string())?;
    crate::commands::reseal_session(session)
}

#[tauri::command]
pub fn strict_disable(state: State<AppState>, master_password: String) -> Result<(), String> {
    let mut guard = state.session.lock().map_err(|_| "busy")?;
    let session = guard.as_mut().ok_or("no vault is unlocked")?;
    session
        .vault
        .disable_strict(&master_password, clavium_security_core::KdfParams::default())
        .map_err(|e| e.to_string())?;
    crate::commands::reseal_session(session)
}

/// Strict unlock: the master password, then Windows Hello.
#[tauri::command]
pub fn vault_unlock_strict(state: State<AppState>, path: String, master_password: String) -> Result<Vec<Record>, String> {
    let path = PathBuf::from(path);
    let bytes = fs::read(&path).map_err(|e| format!("could not read vault file: {e}"))?;
    let vault_id = Vault::read_header(&bytes).map_err(|e| e.to_string())?.vault_id.to_string();
    let secret = secret_from_signature(&native::sign(&vault_id, &challenge(&vault_id))?);
    let vault = Vault::open_strict(&bytes, &master_password, &strict_device_id(&vault_id), &secret).map_err(|e| e.to_string())?;
    let records = vault.list_records();
    *state.session.lock().map_err(|_| "busy")? = Some(VaultSession { vault, path });
    if let Ok(mut teams) = state.teams.lock() {
        teams.lock();
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_signature_always_gives_the_same_secret() {
        assert_eq!(secret_from_signature(b"sig"), secret_from_signature(b"sig"));
        assert_ne!(secret_from_signature(b"sig"), secret_from_signature(b"other"));
        assert_ne!(challenge("a"), challenge("b"));
        assert_eq!(credential_id("v"), "hello:v");
    }
}
