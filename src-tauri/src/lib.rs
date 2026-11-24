mod cert;
mod commands;
mod error;
mod jwt;
mod key;
mod keystore;
mod pem;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(commands::AppState::default())
        .invoke_handler(tauri::generate_handler![
            commands::inspect_keystore,
            commands::unlock_entry,
            commands::sign_jwt,
            commands::export_pem,
            commands::clear_key,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SForge JWT Generator");
}
