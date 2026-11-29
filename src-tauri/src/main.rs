// OpenTrace OSINT Desktop Application Entrypoint (Tauri 2.0)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct AppStatus {
    pub backend_connected: bool,
    pub ollama_available: bool,
    pub version: String,
}

#[tauri::command]
fn check_system_status() -> AppStatus {
    AppStatus {
        backend_connected: true,
        ollama_available: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

#[tauri::command]
fn export_forensic_vault_local(path: String, data: Vec<u8>) -> Result<String, String> {
    use std::fs::File;
    use std::io::Write;

    let mut file = File::create(&path).map_err(|e| e.to_string())?;
    file.write_all(&data).map_err(|e| e.to_string())?;
    Ok(format!("Successfully exported {} bytes to {}", data.len(), path))
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .invoke_handler(tauri::generate_handler![
            check_system_status,
            export_forensic_vault_local
        ])
        .run(tauri::generate_context!())
        .expect("error while running OpenTrace desktop application");
}
