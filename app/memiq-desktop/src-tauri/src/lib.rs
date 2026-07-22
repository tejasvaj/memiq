// MEMIQ desktop shell
// ===================
// On launch, this spawns the packaged Python engine (memiq-engine.exe) as a
// background child process so the user never has to start it by hand. When the
// app window closes, the engine is terminated with it. In development we fall
// back to the copy under dist/; in a bundled build we use the engine folder
// shipped as a resource next to the app.

use std::process::{Child, Command};
use std::sync::Mutex;
use tauri::Manager;

// Holds the running engine process so we can kill it on exit.
struct EngineProcess(Mutex<Option<Child>>);

#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

// Try a list of candidate paths and launch the first engine exe that exists.
fn spawn_engine(app: &tauri::App) -> Option<Child> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();

    // 1. Bundled: <resources>/engine/memiq-engine.exe
    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("engine").join("memiq-engine.exe"));
    }

    // 2. Development: project-root/dist/memiq-engine/memiq-engine.exe
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(
            cwd.join("..")
                .join("..")
                .join("..")
                .join("dist")
                .join("memiq-engine")
                .join("memiq-engine.exe"),
        );
        candidates.push(
            cwd.join("dist")
                .join("memiq-engine")
                .join("memiq-engine.exe"),
        );
    }

    for path in candidates {
        if path.exists() {
            println!("[memiq] starting engine: {}", path.display());
            let mut cmd = Command::new(&path);
            // On Windows, prevent a console window from flashing up.
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            match cmd.spawn() {
                Ok(child) => return Some(child),
                Err(e) => println!("[memiq] failed to start engine: {}", e),
            }
        }
    }
    println!("[memiq] engine exe not found; expecting a manually-started bridge");
    None
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(EngineProcess(Mutex::new(None)))
        .setup(|app| {
            let child = spawn_engine(app);
            let state = app.state::<EngineProcess>();
            *state.0.lock().unwrap() = child;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                let state = window.state::<EngineProcess>();
                let child_opt = state.0.lock().unwrap().take();
                if let Some(mut child) = child_opt {
                    let _ = child.kill();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![greet])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
