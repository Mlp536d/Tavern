//! taverne-fenetre : l'interface graphique de taverne (egui).
//!
//! Même dossier de données que la CLI (mode portable : « taverne-data » à
//! côté de l'exécutable, ou la variable TAVERNE_DATA), même module `client`.
//! Se lance d'un double-clic.

// Sous Windows, pas de fenêtre de console derrière la fenêtre graphique.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod etat;

use eframe::egui;
use std::path::PathBuf;

fn main() -> eframe::Result {
    let data = taverne::client::data_dir(std::env::var_os("TAVERNE_DATA").map(PathBuf::from));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("taverne")
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([560.0, 360.0]),
        ..Default::default()
    };
    eframe::run_native(
        "taverne",
        options,
        Box::new(move |cc| {
            app::theme(&cc.egui_ctx);
            Ok(Box::new(app::App::new(data)))
        }),
    )
}
