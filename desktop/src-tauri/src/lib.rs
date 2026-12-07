mod bridge;
mod browser_passkey;
mod commands;
mod guard;
mod hello;
mod managed;
mod teams;
mod state;

use state::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::default())
        .setup(|app| {
            bridge::spawn(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_exists,
            commands::vault_create,
            commands::vault_unlock,
            commands::vault_lock,
            commands::vault_is_unlocked,
            commands::vault_export_sealed,
            commands::vault_list_records,
            commands::vault_add_record,
            commands::vault_update_record,
            commands::vault_delete_record,
            commands::generate_password,
            commands::totp_code,
            commands::categories_list,
            commands::record_kinds,
            commands::vault_set_category,
            commands::vault_folders,
            commands::vault_change_master_password,
            commands::vault_create_recovery_key,
            commands::sync_keyring_header,
            commands::sync_state,
            commands::sync_apply_pull,
            commands::sync_mark_pushed,
            commands::vault_health,
            commands::vault_category_counts,
            commands::vault_restore_from_keyring,
            bridge::bridge_generate_pairing_code,
            bridge::bridge_list_paired,
            bridge::bridge_revoke_paired,
            managed::managed_settings,
            teams::team_invoke,
            guard::check_link,
            guard::share_create,
            guard::breach_prefixes,
            guard::breach_apply,
            hello::hello_status,
            hello::hello_enable,
            hello::hello_disable,
            hello::vault_unlock_hello,
            hello::strict_status,
            hello::strict_enable,
            hello::strict_disable,
            hello::strict_adopt,
            hello::vault_unlock_strict,
            browser_passkey::passkey_browser_sign_in,
            browser_passkey::passkey_browser_add,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
