#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[path = "gui/app.rs"]
mod app;
#[path = "gui/screens.rs"]
mod screens;
#[path = "gui/tasks.rs"]
mod tasks;
#[path = "gui/theme.rs"]
mod theme;
#[path = "gui/topology.rs"]
mod topology;

use clap::Parser;
use eframe::egui;
use std::{path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(version, about = "NetMapper — графическая карта сети")]
struct Args {
    /// Использовать этот файл TOML.
    #[arg(long)]
    config: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let path = args.config.map_or_else(netmapper::config::default_path, Ok);
    let result = path.and_then(|path| {
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1250.0, 800.0])
                .with_min_inner_size([900.0, 620.0]),
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        };
        eframe::run_native(
            "NetMapper",
            options,
            Box::new(move |cc| {
                theme::configure(&cc.egui_ctx);
                Ok(Box::new(app::NetMapper::new(&cc.egui_ctx, path)))
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("NetMapper: {error:#}");
            #[cfg(windows)]
            rfd::MessageDialog::new()
                .set_title("NetMapper")
                .set_description(format!("{error:#}"))
                .set_level(rfd::MessageLevel::Error)
                .show();
            ExitCode::FAILURE
        }
    }
}
