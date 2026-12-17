//! tavern-gui : l'interface graphique de tavern (egui).
//!
//! Même dossier de données que la CLI (mode portable : « tavern-data » à
//! côté de l'exécutable, ou la variable TAVERN_DATA), même module `client`.
//! Se lance d'un double-clic.

// Sous Windows, pas de fenêtre de console derrière la fenêtre graphique.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod polices;
mod etat;

use eframe::egui;

fn main() -> eframe::Result {
    let data = tavern::client::data_dir(tavern::client::data_env());
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("tavern")
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([560.0, 360.0]),
        ..Default::default()
    };
    eframe::run_native(
        "tavern",
        options,
        Box::new(move |cc| {
            app::theme(&cc.egui_ctx);
            Ok(Box::new(app::App::new(data)))
        }),
    )
}
