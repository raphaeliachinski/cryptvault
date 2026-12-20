// Sem janela de console no Windows (release).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod creds;
mod jobs;
mod session;

use eframe::egui;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("CryptVault")
            .with_inner_size([960.0, 620.0])
            .with_min_inner_size([720.0, 460.0])
            .with_drag_and_drop(true)
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../icons/256x256.png"))
                    .expect("ícone embutido válido"),
            ),
        ..Default::default()
    };
    eframe::run_native(
        "CryptVault",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    )
}
